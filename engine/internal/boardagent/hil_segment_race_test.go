// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fullFakeBoardClient struct {
	mu              sync.Mutex
	snapshot        board.Snapshot
	statusErr       error
	beginErr        error
	finishErr       error
	claimErr        error
	completeErr     error
	historyErr      error
	artifactErr     error
	heartbeatErrs   []error
	heartbeatCalls  int
	heartbeatResp   boardclient.HolderLiveness
	heartbeatSnapFn func(call int) (board.Snapshot, boardclient.HolderLiveness, error)
	statusFn        func(call int) (board.Snapshot, error)
	statusCalls     int

	workload     hilspec.Workload
	observations []hilspec.HistoricalObservation
	artifactData []byte

	claimedAssignment *store.BoardHILAssignment
	begunSegments     []string
	finishedOutcomes  []string
	completed         []store.BoardHILCompletion
}

func (f *fullFakeBoardClient) Status(_ context.Context, _ string) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCalls++
	if f.statusFn != nil {
		return f.statusFn(f.statusCalls)
	}
	if f.statusErr != nil {
		return board.Snapshot{}, f.statusErr
	}
	return f.snapshot, nil
}

func (f *fullFakeBoardClient) AcknowledgeGrant(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshot, nil
}

func (f *fullFakeBoardClient) ObserveAgentGeneration(_ context.Context, _ string, _ uint64) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshot, nil
}

func (f *fullFakeBoardClient) BeginSegment(_ context.Context, _ boardclient.LeaseToken, _ string, key string, _, _ time.Duration) (store.BoardSegment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beginErr != nil {
		return store.BoardSegment{}, f.beginErr
	}
	f.begunSegments = append(f.begunSegments, key)
	return store.BoardSegment{ID: "seg-" + key, Key: key}, nil
}

func (f *fullFakeBoardClient) FinishSegment(_ context.Context, _ boardclient.LeaseToken, _, _, outcome string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finishedOutcomes = append(f.finishedOutcomes, outcome)
	return f.finishErr
}

func (f *fullFakeBoardClient) ClaimNextHILAttempt(_ context.Context, _, _, _ string, _ int, _ int64, _ float64, _ json.RawMessage) (*store.BoardHILAssignment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimErr != nil {
		return nil, f.claimErr
	}
	return f.claimedAssignment, nil
}

func (f *fullFakeBoardClient) CompleteHILAttempt(_ context.Context, _ boardclient.LeaseToken, _ store.BoardHILAssignment, completion store.BoardHILCompletion) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completed = append(f.completed, completion)
	return f.completeErr
}

func (f *fullFakeBoardClient) HILObservations(_ context.Context, _ string, _ catalog.Task) (hilspec.Workload, []hilspec.HistoricalObservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.historyErr != nil {
		return hilspec.Workload{}, nil, f.historyErr
	}
	return f.workload, f.observations, nil
}

func (f *fullFakeBoardClient) FetchPinnedArtifact(_ context.Context, _, _, _ string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.artifactErr != nil {
		return nil, f.artifactErr
	}
	return f.artifactData, nil
}

func (f *fullFakeBoardClient) Heartbeat(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, boardclient.HolderLiveness, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heartbeatCalls++
	if f.heartbeatSnapFn != nil {
		return f.heartbeatSnapFn(f.heartbeatCalls)
	}
	if f.heartbeatCalls <= len(f.heartbeatErrs) && f.heartbeatErrs[f.heartbeatCalls-1] != nil {
		return board.Snapshot{}, boardclient.HolderLiveness{}, f.heartbeatErrs[f.heartbeatCalls-1]
	}
	return f.snapshot, f.heartbeatResp, nil
}

func makeValidHILFixture(t *testing.T, boardID string, now time.Time) (string, catalog.Task, hilspec.Workload, store.BoardHILAssignment, []byte) {
	t.Helper()
	root := t.TempDir()
	manifestRel := "examples/demo/hil.conf"
	manifestFull := filepath.Join(root, filepath.FromSlash(manifestRel))
	if err := os.MkdirAll(filepath.Dir(manifestFull), 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{
		"HIL_MODE=uart_scrape",
		`HIL_EXPECT="verdict=PASS_COMPLETE"`,
		"HIL_TIMEOUT_S=20",
		"HIL_MAX_TIMEOUT_S=60",
	}, "\n") + "\n"
	if err := os.WriteFile(manifestFull, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	artifactBytes := []byte("ra8-hil-firmware-image-bytes")
	sum := sha256.Sum256(artifactBytes)
	artifactPath := "out/demo.bin"

	task := catalog.Task{
		Name:            "hil-demo-uart",
		Version:         1,
		Tier:            "required",
		Scope:           "hil",
		OS:              []string{"linux"},
		DeadlineSeconds: 120,
		BoardPolicy:     "exclusive",
		Retry:           catalog.RetryPolicy{MaxAttempts: 1},
		HIL: &catalog.HILTask{
			BoardID:              boardID,
			BoardModel:           "ek-ra8d2",
			ManifestPath:         manifestRel,
			ProgramFamily:        "demo-uart",
			Mode:                 "uart_scrape",
			ObservationStep:      "observe",
			FlashRestoreSeconds:  10,
			TimeoutDeclared:      true,
			TimeoutSeconds:       20,
			SafetyMaximumSeconds: 60,
			Artifact:             catalog.HILArtifact{FromTask: "build-demo", Path: artifactPath},
		},
		Steps: []catalog.Step{
			{Name: "flash", Program: "flash-tool"},
			{Name: "observe", Program: "uart-tool"},
		},
	}
	if err := catalog.ValidateTask(task); err != nil {
		t.Fatalf("test fixture task invalid: %v", err)
	}

	workload := hilspec.Workload{
		ManifestPath:    manifestRel,
		BoardModel:      "ek-ra8d2",
		FixtureRevision: "rev-1",
		ProfileSHA256:   strings.Repeat("a", 64),
		ProgramFamily:   "demo-uart",
		Mode:            hilspec.ModeUARTScrape,
	}

	assignment := store.BoardHILAssignment{
		Attempt: store.Attempt{
			ID:         "0195f100-0000-7000-8000-000000000001",
			State:      "running",
			StartedAt:  now.Add(-time.Second),
			DeadlineAt: now.Add(2 * time.Minute),
		},
		Task:               task,
		CatalogSHA256:      strings.Repeat("b", 64),
		ArtifactAttemptID:  "0195f100-0000-7000-8000-000000000002",
		ArtifactPath:       artifactPath,
		ArtifactSHA256:     hex.EncodeToString(sum[:]),
		ArtifactTotalBytes: int64(len(artifactBytes)),
		HILTiming: &store.HILTimingEvidence{
			Workload: workload,
			Decision: hilspec.Decision{
				ValidityWindow:    25 * time.Second,
				FlashRestoreBound: 10 * time.Second,
				SafetyMaximum:     60 * time.Second,
				Source:            "manifest_fallback",
			},
		},
	}
	return root, task, workload, assignment, artifactBytes
}

func activeBoardSnapshot(boardID, leaseID string, gen uint64, expiresAt time.Time) board.Snapshot {
	return board.Snapshot{
		BoardID:        boardID,
		Phase:          board.Active,
		Generation:     gen,
		AgentHighWater: gen,
		Version:        1,
		Lease: &board.Lease{
			ID:              leaseID,
			WaiterID:        "waiter-1",
			Generation:      gen,
			DeadlineVersion: 1,
			ExpiresAt:       expiresAt,
		},
	}
}

func TestBoardAgentHILTimingDecisionAndValidation(t *testing.T) {
	now := time.Now().UTC()
	root, task, workload, _, _ := makeValidHILFixture(t, "board-hil-1", now)

	obs := make([]hilspec.HistoricalObservation, 6)
	for i := range obs {
		obs[i] = hilspec.HistoricalObservation{
			Workload:         workload,
			Duration:         time.Duration(6+i) * time.Second,
			Succeeded:        true,
			EvidenceComplete: true,
		}
	}

	hw, err := NewFileHighWater(filepath.Join(newPrivateStateDir(t), "state"), "board-hil-1")
	if err != nil {
		t.Fatal(err)
	}
	bare, err := New("board-hil-1", bareStatusClient{}, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.HILTimingDecision(context.Background(), root, task, 60*time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("bare client should fail HILTimingDecision: %v", err)
	}

	fake := &fullFakeBoardClient{workload: workload, observations: obs}
	agent, err := New("board-hil-1", fake, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.HILTimingDecision(nil, root, task, 60*time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("nil ctx should fail: %v", err)
	}
	if _, err := agent.HILTimingDecision(context.Background(), "", task, 60*time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("empty root should fail: %v", err)
	}

	decision, err := agent.HILTimingDecision(context.Background(), root, task, 60*time.Second)
	if err != nil {
		t.Fatalf("HILTimingDecision happy path: %v", err)
	}
	if decision.Samples != 6 || decision.ValidityWindow <= 0 {
		t.Fatalf("unexpected HILTimingDecision: %+v", decision)
	}

	// Workload mismatch and history client error
	fake.workload.FixtureRevision = ""
	if _, err := agent.HILTimingDecision(context.Background(), root, task, 60*time.Second); !errors.Is(err, hilspec.ErrInvalidHistory) {
		t.Fatalf("missing FixtureRevision should fail ErrInvalidHistory, got %v", err)
	}
	fake.workload = workload
	fake.historyErr = errors.New("history offline")
	if _, err := agent.HILTimingDecision(context.Background(), root, task, 60*time.Second); err == nil {
		t.Fatal("expected history error")
	}
	fake.historyErr = nil

	// Manifest timeout mismatch against catalog
	badTask := task
	hilCopy := *task.HIL
	hilCopy.TimeoutSeconds = 25
	badTask.HIL = &hilCopy
	if _, err := agent.HILTimingDecision(context.Background(), root, badTask, 60*time.Second); !errors.Is(err, catalog.ErrInvalidCatalog) {
		t.Fatalf("manifest timeout mismatch should return ErrInvalidCatalog, got %v", err)
	}
}

func TestBoardAgentClaimCompleteAndRunSegmentConcurrency(t *testing.T) {
	now := time.Now().UTC()
	_, _, _, assignment, _ := makeValidHILFixture(t, "board-seg-1", now)

	hw, err := NewFileHighWater(filepath.Join(newPrivateStateDir(t), "state"), "board-seg-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := hw.Advance(4); err != nil {
		t.Fatal(err)
	}
	snap := activeBoardSnapshot("board-seg-1", "0195f100-0000-7000-8000-000000000003", 4, now.Add(15*time.Minute))
	fake := &fullFakeBoardClient{
		snapshot:          snap,
		claimedAssignment: &assignment,
	}
	agent, err := New("board-seg-1", fake, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	token := boardclient.LeaseToken{
		BoardID:    "board-seg-1",
		LeaseID:    "0195f100-0000-7000-8000-000000000003",
		Generation: 4,
		ExpiresAt:  now.Add(15 * time.Minute),
		Version:    1,
	}

	// ClaimNextHILAttempt
	if _, err := agent.ClaimNextHILAttempt(context.Background(), boardclient.LeaseToken{BoardID: "other", LeaseID: "0195f100-0000-7000-8000-000000000003", Generation: 4}, "host", 4, 1<<30, 0.5, nil); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("mismatched boardID should fail ClaimNextHILAttempt: %v", err)
	}
	claimed, err := agent.ClaimNextHILAttempt(context.Background(), token, "host-1", 4, 4<<30, 0.25, json.RawMessage(`{}`))
	if err != nil || claimed == nil || claimed.Attempt.ID != assignment.Attempt.ID {
		t.Fatalf("ClaimNextHILAttempt = %+v, %v", claimed, err)
	}

	// CompleteHILAttempt validation + success
	completion := store.BoardHILCompletion{
		AttemptID:  assignment.Attempt.ID,
		LeaseID:    token.LeaseID,
		Generation: token.Generation,
		Result:     "succeeded",
	}
	if err := agent.CompleteHILAttempt(context.Background(), token, assignment, store.BoardHILCompletion{AttemptID: "other"}); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("mismatched attemptID should fail CompleteHILAttempt: %v", err)
	}
	if err := agent.CompleteHILAttempt(context.Background(), token, assignment, completion); err != nil {
		t.Fatalf("CompleteHILAttempt failed: %v", err)
	}

	// RunSegment validation, error/yield outcomes, and concurrent serialization under -race
	if _, err := agent.RunSegment(context.Background(), token, "0195f100-0000-7000-8000-000000000004", "step", 0, 0, func(context.Context) error { return nil }); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("zero bound should fail RunSegment: %v", err)
	}
	if _, err := agent.RunSegment(context.Background(), token, "0195f100-0000-7000-8000-000000000004", "fail-step", 10*time.Second, time.Second, func(context.Context) error {
		return errors.New("flash failed")
	}); err == nil {
		t.Fatal("expected operation error from RunSegment")
	}

	parentCtx, parentCancel := context.WithCancel(context.Background())
	_, err = agent.RunSegment(parentCtx, token, "0195f100-0000-7000-8000-000000000004", "yield-step", 10*time.Second, time.Second, func(opCtx context.Context) error {
		parentCancel()
		<-opCtx.Done()
		return opCtx.Err()
	})
	if err == nil {
		t.Fatal("expected cancelled error from RunSegment")
	}

	// Concurrent RunSegment calls must serialize via segmentGate without races.
	var active atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, segErr := agent.RunSegment(context.Background(), token, "0195f100-0000-7000-8000-000000000005", "step-k", 5*time.Second, time.Second, func(context.Context) error {
				if active.Add(1) != 1 {
					return errors.New("concurrent hardware segment overlap detected")
				}
				time.Sleep(time.Millisecond)
				active.Add(-1)
				return nil
			})
			if segErr != nil {
				t.Errorf("concurrent RunSegment[%d]: %v", idx, segErr)
			}
		}(i)
	}
	wg.Wait()
}

func TestBoardAgentRunHILAttemptLifecycleAndPreemption(t *testing.T) {
	now := time.Now().UTC()
	root, _, _, assignment, artifactBytes := makeValidHILFixture(t, "board-run-1", now)

	hw, err := NewFileHighWater(filepath.Join(newPrivateStateDir(t), "state"), "board-run-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := hw.Advance(7); err != nil {
		t.Fatal(err)
	}
	snap := activeBoardSnapshot("board-run-1", "0195f100-0000-7000-8000-000000000006", 7, now.Add(20*time.Minute))
	fake := &fullFakeBoardClient{
		snapshot:     snap,
		artifactData: artifactBytes,
		heartbeatResp: boardclient.HolderLiveness{
			Held:       true,
			LeaseID:    "0195f100-0000-7000-8000-000000000006",
			Interval:   250 * time.Millisecond,
			NextBeatBy: now.Add(250 * time.Millisecond),
		},
	}
	agent, err := New("board-run-1", fake, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	token := boardclient.LeaseToken{
		BoardID:    "board-run-1",
		LeaseID:    "0195f100-0000-7000-8000-000000000006",
		Generation: 7,
		ExpiresAt:  now.Add(20 * time.Minute),
		Version:    1,
	}

	// Entry guard: nil runner
	if _, err := agent.RunHILAttempt(context.Background(), token, root, assignment, 60*time.Second, 5*time.Second, nil); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("nil runner should fail: %v", err)
	}

	// Happy path multi-step execution (flash + observe)
	var ranSteps []string
	comp, err := agent.RunHILAttempt(context.Background(), token, root, assignment, 60*time.Second, 5*time.Second,
		func(_ context.Context, checkout string, _ catalog.Task, step catalog.Step) (int, error) {
			ranSteps = append(ranSteps, step.Name)
			if step.Name == "flash" {
				if got, rErr := os.ReadFile(filepath.Join(checkout, filepath.FromSlash(assignment.ArtifactPath))); rErr != nil || string(got) != string(artifactBytes) {
					return 1, errors.New("staged artifact missing or mismatched")
				}
			}
			return 0, nil
		})
	if err != nil {
		t.Fatalf("RunHILAttempt happy path error: %v", err)
	}
	if comp.Result != "succeeded" || !comp.EvidenceComplete || comp.ChildExitCode == nil || *comp.ChildExitCode != 0 || len(ranSteps) != 2 {
		t.Fatalf("unexpected happy completion: %+v, steps=%v", comp, ranSteps)
	}

	// Pre-flight failure: nil HILTiming records synthetic failed step and still completes cleanly
	noTiming := assignment
	noTiming.HILTiming = nil
	comp, err = agent.RunHILAttempt(context.Background(), token, root, noTiming, 60*time.Second, 5*time.Second,
		func(context.Context, string, catalog.Task, catalog.Step) (int, error) {
			t.Fatal("runner must not run when HILTiming is nil")
			return 0, nil
		})
	if err != nil || comp.Result != "failed" || len(comp.Steps) != 1 {
		t.Fatalf("nil HILTiming completion = %+v, %v", comp, err)
	}

	// Pre-flight safety maximum violation
	comp, err = agent.RunHILAttempt(context.Background(), token, root, assignment, 10*time.Second, 5*time.Second,
		func(context.Context, string, catalog.Task, catalog.Step) (int, error) { return 0, nil })
	if err != nil || comp.Result != "failed" || !strings.Contains(comp.Reason, "safety maximum") {
		t.Fatalf("safety maximum violation completion = %+v, %v", comp, err)
	}

	// Preemption between step 1 and step 2 (YieldRequested observed on Reconcile)
	var stepCount atomic.Int32
	fake.statusFn = func(call int) (board.Snapshot, error) {
		s := snap
		if stepCount.Load() >= 1 {
			s.Phase = board.YieldRequested
		}
		return s, nil
	}
	comp, err = agent.RunHILAttempt(context.Background(), token, root, assignment, 60*time.Second, 5*time.Second,
		func(context.Context, string, catalog.Task, catalog.Step) (int, error) {
			stepCount.Add(1)
			return 0, nil
		})
	fake.statusFn = nil
	if err != nil || comp.Result != "preempted" || len(comp.Steps) != 1 {
		t.Fatalf("preempted completion = %+v, %v", comp, err)
	}

	// Non-zero step exit code with long multi-byte UTF-8 reason
	comp, err = agent.RunHILAttempt(context.Background(), token, root, assignment, 60*time.Second, 5*time.Second,
		func(context.Context, string, catalog.Task, catalog.Step) (int, error) {
			return 3, errors.New(strings.Repeat("\u2603", 500))
		})
	if err != nil || comp.Result != "failed" || comp.ChildExitCode == nil || *comp.ChildExitCode != 3 {
		t.Fatalf("failed step completion = %+v, %v", comp, err)
	}
	if !utf8.ValidString(comp.Reason) || len(comp.Reason) > maxCompletionReason {
		t.Fatalf("completion reason not valid bounded UTF-8: len=%d", len(comp.Reason))
	}
}

func TestBoardAgentHeartbeatAndInvariantBoundaries(t *testing.T) {
	// boundedReason
	longUTF8 := strings.Repeat("a", maxCompletionReason-1) + "\u2603tail"
	got := boundedReason(longUTF8)
	if !utf8.ValidString(got) || len(got) > maxCompletionReason || got != strings.Repeat("a", maxCompletionReason-1) {
		t.Fatalf("boundedReason rune boundary failed: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
	invalidUTF8 := "prefix" + string([]byte{0xff, 0xfe}) + "suffix"
	if cleaned := boundedReason(invalidUTF8); !utf8.ValidString(cleaned) || cleaned != "prefixsuffix" {
		t.Fatalf("boundedReason invalid UTF-8 = %q", cleaned)
	}

	// checkStepBoundsAreOperable & checkReservedRecoveryIsOperable
	if err := checkStepBoundsAreOperable(time.Minute, 30*time.Second, 0); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("zero attemptSpan should fail: %v", err)
	}
	if err := checkStepBoundsAreOperable(0, 30*time.Second, time.Minute); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("zero taskDeadline should fail: %v", err)
	}
	if err := checkStepBoundsAreOperable(2*time.Hour, 30*time.Second, 2*time.Hour); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("unclamped taskDeadline > maxBoardOperation should fail: %v", err)
	}
	if err := checkStepBoundsAreOperable(2*time.Hour, 30*time.Second, 30*time.Minute); err != nil {
		t.Fatalf("clamped taskDeadline within attemptSpan should pass: %v", err)
	}
	if err := checkStepBoundsAreOperable(10*time.Minute, 2*time.Hour, 2*time.Hour); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("validityWindow > maxBoardOperation should fail: %v", err)
	}
	if err := checkReservedRecoveryIsOperable(time.Minute, -time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("negative restore bound should fail: %v", err)
	}
	if err := checkReservedRecoveryIsOperable(50*time.Minute, 20*time.Minute); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("sum > maxBoardOperation should fail: %v", err)
	}
	if err := validateHILSafetyMaximum(hilspec.Decision{ValidityWindow: time.Minute}, -1); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("negative safetyMaximum should fail: %v", err)
	}

	// beatInterval, nextBeatWait, beatHalvesAgree
	if beatInterval(0) != defaultHeartbeatInterval || beatInterval(time.Millisecond) != minHeartbeatInterval || beatInterval(24*time.Hour) != board.MaxHeartbeatInterval || beatInterval(2*time.Second) != 2*time.Second {
		t.Fatal("beatInterval bounds mismatch")
	}
	now := time.Now().UTC()
	if nextBeatWait(5*time.Second, time.Time{}, now) != 5*time.Second ||
		nextBeatWait(5*time.Second, now.Add(10*time.Second), now) != 5*time.Second ||
		nextBeatWait(5*time.Second, now.Add(-time.Second), now) != minHeartbeatInterval ||
		nextBeatWait(5*time.Second, now.Add(2*time.Second), now) != 2*time.Second {
		t.Fatal("nextBeatWait bounds mismatch")
	}
	if !beatHalvesAgree(board.Snapshot{}, boardclient.HolderLiveness{Held: false}) ||
		beatHalvesAgree(board.Snapshot{Lease: &board.Lease{ID: "l1"}}, boardclient.HolderLiveness{Held: false}) ||
		!beatHalvesAgree(board.Snapshot{Lease: &board.Lease{ID: "l1"}}, boardclient.HolderLiveness{Held: true}) {
		t.Fatal("beatHalvesAgree contract failed")
	}

	// ReportAlive mismatch rejections & KeepAlive blip -> settled ErrStaleLease
	hw, err := NewFileHighWater(filepath.Join(newPrivateStateDir(t), "state"), "board-hb-1")
	if err != nil {
		t.Fatal(err)
	}
	snap := activeBoardSnapshot("board-hb-1", "0195f100-0000-7000-8000-000000000007", 2, now.Add(10*time.Minute))
	fake := &fullFakeBoardClient{snapshot: snap}
	agent, err := New("board-hb-1", fake, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	token := boardclient.LeaseToken{BoardID: "board-hb-1", LeaseID: "0195f100-0000-7000-8000-000000000007", Generation: 2}

	fake.heartbeatSnapFn = func(call int) (board.Snapshot, boardclient.HolderLiveness, error) {
		switch call {
		case 1:
			bad := snap
			bad.BoardID = "wrong-board"
			return bad, boardclient.HolderLiveness{Held: true, LeaseID: "0195f100-0000-7000-8000-000000000007"}, nil
		case 2:
			return snap, boardclient.HolderLiveness{Held: true, LeaseID: "0195f100-0000-7000-8000-000000000008"}, nil
		case 3:
			return snap, boardclient.HolderLiveness{Held: false}, nil
		default:
			return board.Snapshot{BoardID: "board-hb-1"}, boardclient.HolderLiveness{Held: false}, nil
		}
	}
	if _, err := agent.ReportAlive(context.Background(), token); !errors.Is(err, boardclient.ErrInvalidRequest) {
		t.Fatalf("wrong boardID expected ErrInvalidRequest, got %v", err)
	}
	if _, err := agent.ReportAlive(context.Background(), token); !errors.Is(err, boardclient.ErrInvalidRequest) {
		t.Fatalf("wrong leaseID expected ErrInvalidRequest, got %v", err)
	}
	if _, err := agent.ReportAlive(context.Background(), token); !errors.Is(err, boardclient.ErrInvalidRequest) {
		t.Fatalf("disagreeing halves expected ErrInvalidRequest, got %v", err)
	}
	if _, err := agent.ReportAlive(context.Background(), token); !errors.Is(err, boardclient.ErrStaleLease) {
		t.Fatalf("missing lease expected ErrStaleLease, got %v", err)
	}

	// KeepAlive should ride through a transient blip and exit on settled ErrStaleLease.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fake.heartbeatCalls = 0
	agent.clock = func() time.Time { return now.Add(2 * time.Minute) }
	fake.heartbeatSnapFn = func(call int) (board.Snapshot, boardclient.HolderLiveness, error) {
		switch call {
		case 1:
			return snap, boardclient.HolderLiveness{Held: true, LeaseID: "0195f100-0000-7000-8000-000000000007", Interval: 250 * time.Millisecond, NextBeatBy: now.Add(time.Minute)}, nil
		case 2:
			return board.Snapshot{}, boardclient.HolderLiveness{}, errors.New("transient blip")
		default:
			return board.Snapshot{}, boardclient.HolderLiveness{}, boardclient.ErrStaleLease
		}
	}
	if err := agent.KeepAlive(ctx, token); !errors.Is(err, boardclient.ErrStaleLease) {
		t.Fatalf("KeepAlive expected ErrStaleLease after blip, got %v", err)
	}
}

func FuzzBoundedReasonAndStepBounds(f *testing.F) {
	f.Add(strings.Repeat("\u2603", 400), int64(60), int64(30), int64(120), int64(10), "ek-ra8d2-01")
	f.Add(string([]byte{0xff, 0xfe, 'a', 'b'}), int64(0), int64(-5), int64(10), int64(3600), "../bad")
	f.Add("ordinary failure reason", int64(7200), int64(100), int64(1800), int64(5), "board_1.rev")

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, reason string, taskSec, validSec, spanSec, restoreSec int64, boardID string) {
		out := boundedReason(reason)
		if !utf8.ValidString(out) {
			t.Fatalf("boundedReason produced invalid UTF-8")
		}
		if len(out) > maxCompletionReason {
			t.Fatalf("boundedReason length %d > %d", len(out), maxCompletionReason)
		}
		_ = checkStepBoundsAreOperable(time.Duration(taskSec)*time.Second, time.Duration(validSec)*time.Second, time.Duration(spanSec)*time.Second)
		_ = checkReservedRecoveryIsOperable(time.Duration(spanSec)*time.Second, time.Duration(restoreSec)*time.Second)
		iv := beatInterval(time.Duration(taskSec) * time.Millisecond)
		if iv < minHeartbeatInterval || iv > board.MaxHeartbeatInterval {
			t.Fatalf("beatInterval out of range: %v", iv)
		}
		w := nextBeatWait(iv, now.Add(time.Duration(validSec)*time.Millisecond), now)
		if w < minHeartbeatInterval || w > iv {
			t.Fatalf("nextBeatWait out of range: %v (iv=%v)", w, iv)
		}
		_ = validBoardID(boardID)
	})
}
