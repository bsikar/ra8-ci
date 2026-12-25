// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
)

func TestStoreLocalAndRecordedStepDurationGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Second)

	valid := LocalRunInput{
		StartedAt:  t0,
		FinishedAt: t1,
		DurationNS: (12 * time.Second).Nanoseconds(),
		Steps: []LocalStepInput{
			{Key: "step-1", StartedAt: t0, EndedAt: t1, DurationNS: (10 * time.Second).Nanoseconds()},
		},
	}
	if err := checkLocalRunDurations(valid); err != nil {
		t.Fatalf("valid checkLocalRunDurations = %v", err)
	}
	overRun := valid
	overRun.DurationNS = (20 * time.Second).Nanoseconds()
	if err := checkLocalRunDurations(overRun); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize run duration = %v, want ErrInvalid", err)
	}
	overStep := valid
	overStep.Steps = []LocalStepInput{
		{Key: "step-1", StartedAt: t0, EndedAt: t1, DurationNS: (20 * time.Second).Nanoseconds()},
	}
	if err := checkLocalRunDurations(overStep); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize step duration = %v, want ErrInvalid", err)
	}
	if err := checkLocalDurationFitsStamps("huge-span", 0, t0, t0.AddDate(300, 0, 0)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("300-year saturated span = %v, want ErrInvalid", err)
	}
	if err := checkRecordedStepDuration(StepInput{StartedAt: t0, EndedAt: t1, DurationNS: (14 * time.Second).Nanoseconds()}); err != nil {
		t.Fatalf("valid checkRecordedStepDuration = %v", err)
	}
	if err := checkRecordedStepDuration(StepInput{StartedAt: t0, EndedAt: t1, DurationNS: (25 * time.Second).Nanoseconds()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize checkRecordedStepDuration = %v, want ErrInvalid", err)
	}
}

func TestStoreHILTerminalStatesBoardIDAndRace(t *testing.T) {
	for _, st := range []string{"running", "succeeded", "failed", "timed_out", "cancelled", "preempted"} {
		if !validHILTerminalState(st) {
			t.Errorf("validHILTerminalState(%q) = false, want true", st)
		}
	}
	if validHILTerminalState("") || validHILTerminalState("queued") || validHILTerminalState("bogus") {
		t.Fatal("invalid HIL state unexpectedly accepted")
	}
	if got := taskResultForHIL(BoardHILCompletion{Result: "preempted"}, true); got != "cancelled" {
		t.Fatalf("preempted+cancelled = %q, want cancelled", got)
	}
	if got := taskResultForHIL(BoardHILCompletion{Result: "preempted"}, false); got != "scheduled" {
		t.Fatalf("preempted+active = %q, want scheduled", got)
	}
	if got := taskResultForHIL(BoardHILCompletion{Result: "succeeded", EvidenceComplete: false}, false); got != "failed" {
		t.Fatalf("succeeded+incomplete = %q, want failed", got)
	}
	if got := taskResultForHIL(BoardHILCompletion{Result: "succeeded", EvidenceComplete: true}, false); got != "succeeded" {
		t.Fatalf("succeeded+complete = %q, want succeeded", got)
	}
	if !validBoardID("ek-ra8d2_bench.01") {
		t.Fatal("valid board ID rejected")
	}
	for _, bad := range []string{"", " padded ", strings.Repeat("b", 129)} {
		if validBoardID(bad) {
			t.Errorf("validBoardID(%q) = true, want false", bad)
		}
	}

	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = checkLocalDurationFitsStamps("race", (4 * time.Second).Nanoseconds(), t0, t1)
			_ = validHILTerminalState("succeeded")
			_ = taskResultForHIL(BoardHILCompletion{Result: "succeeded", EvidenceComplete: true}, false)
			_ = validBoardID("ek-ra8d2")
		}()
	}
	wg.Wait()
}

func TestStoreStateMachinesIDsAndTransitionsRace(t *testing.T) {
	id, err := NewID()
	if err != nil || !ValidID(id) {
		t.Fatalf("NewID() = (%q, %v)", id, err)
	}
	for _, bad := range []string{"", "not-a-uuid", "0195b6a0-0000-4000-8000-000000000001"} {
		if ValidID(bad) {
			t.Errorf("ValidID(%q) = true, want false", bad)
		}
	}

	if err := checkRunTransition("queued", "running"); err != nil {
		t.Fatalf("queued->running = %v", err)
	}
	if err := checkRunTransition("running", "terminal"); err != nil {
		t.Fatalf("running->terminal = %v", err)
	}
	if err := checkRunTransition("terminal", "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("terminal->running = %v, want ErrConflict", err)
	}
	if err := checkRunTransition("queued", "queued"); !errors.Is(err, ErrConflict) {
		t.Fatalf("queued->queued = %v, want ErrConflict", err)
	}
	if err := checkRunTransition("bogus", "running"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bogus->running = %v, want ErrInvalid", err)
	}
	if err := checkRunTransition("running", "bogus"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("running->bogus = %v, want ErrInvalid", err)
	}
	if err := checkTaskTransition("running", "scheduled"); err != nil {
		t.Fatalf("task running->scheduled = %v", err)
	}
	if err := checkTaskTransition("succeeded", "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("task succeeded->running = %v", err)
	}
	if err := checkAttemptTransition("issued", "acknowledged"); err != nil {
		t.Fatalf("attempt issued->acknowledged = %v", err)
	}
	if err := checkAttemptTransition("lost", "running"); !errors.Is(err, ErrConflict) {
		t.Fatalf("attempt lost->running = %v", err)
	}
	if !TerminalRunState("terminal") || TerminalRunState("running") || !KnownRunState("queued") || KnownRunState("bogus") {
		t.Fatal("unexpected run state predicates")
	}
	if !terminalTaskState("skipped") || terminalTaskState("running") || !runStartable("queued") || runStartable("terminal") {
		t.Fatal("unexpected task/startable predicates")
	}
	if !attemptReapable("issued") || attemptReapable("succeeded") {
		t.Fatal("unexpected attemptReapable predicate")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if next, err := NewID(); err != nil || !ValidID(next) {
				t.Errorf("concurrent NewID = (%q, %v)", next, err)
			}
			_ = checkRunTransition("queued", "terminal")
			_ = checkTaskTransition("scheduled", "running")
			_ = checkAttemptTransition("running", "succeeded")
		}()
	}
	wg.Wait()
}

func TestStoreWorkerSourcePolicyRetentionAndHoldersRace(t *testing.T) {
	shaA := strings.Repeat("a", 40)
	shaB := strings.Repeat("b", 40)

	legacy, err := NewWorkerSourcePolicy(shaA, nil)
	if err != nil || !legacy.Enabled() || !legacy.allows("bsikar/ra8-ci", shaA) || legacy.allows("bsikar/ra8-ci", shaB) {
		t.Fatalf("legacy policy = (%+v, %v)", legacy, err)
	}
	if _, err := NewWorkerSourcePolicy("bad-sha", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid legacy sha = %v", err)
	}
	pinned, err := NewWorkerSourcePolicy("", map[string][]string{"bsikar/ra8-ci": {shaA, shaB}})
	if err != nil || !pinned.Enabled() || !pinned.allows("bsikar/ra8-ci", shaB) || pinned.allows("bsikar/other", shaA) {
		t.Fatalf("pinned policy = (%+v, %v)", pinned, err)
	}
	for _, bad := range []map[string][]string{
		{"bad repo": {shaA}},
		{"bsikar/ra8-ci": {}},
		{"bsikar/ra8-ci": {"not-a-sha"}},
		{"bsikar/ra8-ci": {shaA, shaA}},
	} {
		if _, err := NewWorkerSourcePolicy("", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("NewWorkerSourcePolicy(%v) = %v, want ErrInvalid", bad, err)
		}
	}

	def := DefaultRetentionPolicy()
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultRetentionPolicy().Validate() = %v", err)
	}
	badPolicies := []func(*RetentionPolicy){
		func(p *RetentionPolicy) { p.TerminalEvidence = 0 },
		func(p *RetentionPolicy) { p.Processed = 0 },
		func(p *RetentionPolicy) { p.YieldSamples = 0 },
		func(p *RetentionPolicy) { p.YieldSamples = time.Second },
		func(p *RetentionPolicy) { p.HILObservations = 0 },
		func(p *RetentionPolicy) { p.TelemetryRaw = 0 },
		func(p *RetentionPolicy) { p.BatchSize = 0 },
		func(p *RetentionPolicy) { p.BatchSize = 50001 },
	}
	for i, mutate := range badPolicies {
		p := def
		mutate(&p)
		if err := p.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("badPolicy[%d].Validate() = %v, want ErrInvalid", i, err)
		}
	}

	if got := UnclaimedLeaseHolders(RunnerVM{ID: "r1", ExternalRunnerName: "vm-1"}); len(got) != 2 {
		t.Fatalf("UnclaimedLeaseHolders both = %v", got)
	}
	if got := UnclaimedLeaseHolders(RunnerVM{ID: "same", ExternalRunnerName: "same"}); len(got) != 1 {
		t.Fatalf("UnclaimedLeaseHolders dup = %v", got)
	}
	if got := UnclaimedLeaseHolders(RunnerVM{}); len(got) != 0 {
		t.Fatalf("UnclaimedLeaseHolders empty = %v", got)
	}

	evs := demandEvents([]DemandRecord{{Event: demand.Event{DeliveryID: "d1"}}})
	if len(evs) != 1 || evs[0].DeliveryID != "d1" {
		t.Fatalf("demandEvents = %+v", evs)
	}
	for _, out := range demandOutcomes() {
		if err := recordedDemand(out, nil); err != nil {
			t.Errorf("recordedDemand(%q) = %v", out, err)
		}
	}
	if err := recordedDemand(DemandOutcome("bogus"), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bogus recordedDemand = %v", err)
	}
	if err := recordedDemand(demandAccepted, ErrConflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("error recordedDemand = %v", err)
	}
}

func TestStoreBoardProjectionAuthorizeBoundsAndInvariantsRace(t *testing.T) {
	wID, _ := NewID()
	lID, _ := NewID()
	snap := board.Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          board.Active,
		Version:        3,
		Generation:     2,
		AgentHighWater: 5,
		NextSequence:   4,
		Lease:          &board.Lease{ID: lID, Holder: "holder-1", Generation: 2},
		Queue:          []board.Waiter{{ID: wID, LeaseID: lID, Holder: "holder-1", Class: board.ClassHuman, Sequence: 1}},
	}
	human := BoardActor{id: "holder-1", kind: "human", role: "board_human", boardID: "ek-ra8d2"}
	op := BoardActor{id: "op-1", kind: "human", role: "operator", boardID: "ek-ra8d2"}
	ba := BoardActor{id: "ba-1", kind: "board_agent", role: "board_agent", boardID: "ek-ra8d2"}
	sys := BoardActor{id: "sys-1", kind: "system", role: "system", boardID: "ek-ra8d2"}
	other := BoardActor{id: "other", kind: "agent", role: "submitter", boardID: "ek-ra8d2"}

	if human.ID() != "holder-1" {
		t.Fatalf("BoardActor.ID() = %q", human.ID())
	}
	if _, err := authorizeAndBindCommand(BoardActor{id: "x", boardID: "wrong"}, snap, board.Tick{}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong board = %v", err)
	}
	if _, err := authorizeAndBindCommand(human, snap, board.Enqueue{Waiter: board.Waiter{ID: wID, LeaseID: lID, Holder: "holder-1", Class: board.ClassHuman}}, ""); err != nil {
		t.Fatalf("valid Enqueue = %v", err)
	}
	if _, err := authorizeAndBindCommand(other, snap, board.Enqueue{Waiter: board.Waiter{ID: wID, LeaseID: lID, Holder: "other", Class: board.ClassHuman}}, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong class Enqueue = %v", err)
	}
	for _, cmd := range []board.Command{
		board.CancelWaiter{WaiterID: wID},
		board.RequestYield{WaiterID: wID},
		board.BeginDrain{},
		board.Release{},
		board.Extend{},
		board.HolderHeartbeat{},
	} {
		if _, err := authorizeAndBindCommand(human, snap, cmd, "proof"); err != nil {
			t.Errorf("holder %T = %v", cmd, err)
		}
		if _, err := authorizeAndBindCommand(other, snap, cmd, "proof"); !errors.Is(err, ErrDenied) {
			t.Errorf("non-holder %T = %v, want ErrDenied", cmd, err)
		}
	}
	if _, err := authorizeAndBindCommand(op, snap, board.CancelWaiter{WaiterID: wID}, ""); err != nil {
		t.Fatalf("operator CancelWaiter = %v", err)
	}
	if _, err := authorizeAndBindCommand(ba, snap, board.AcknowledgeGrant{}, ""); err != nil {
		t.Fatalf("board_agent AcknowledgeGrant = %v", err)
	}
	if _, err := authorizeAndBindCommand(ba, snap, board.ObserveAgentGeneration{}, ""); err != nil {
		t.Fatalf("board_agent ObserveAgentGeneration = %v", err)
	}
	if _, err := authorizeAndBindCommand(sys, snap, board.AgentUnavailable{}, ""); err != nil {
		t.Fatalf("system AgentUnavailable = %v", err)
	}
	if _, err := authorizeAndBindCommand(op, snap, board.BeginRecovery{}, ""); err != nil {
		t.Fatalf("operator BeginRecovery = %v", err)
	}
	boundRec, err := authorizeAndBindCommand(op, snap, board.CompleteRecovery{AgentHighWater: 999}, "rcpt")
	if err != nil || boundRec.(board.CompleteRecovery).AgentHighWater != 5 {
		t.Fatalf("CompleteRecovery pinned highWater = (%+v, %v)", boundRec, err)
	}
	if _, err := authorizeAndBindCommand(op, snap, board.Quarantine{}, ""); err != nil {
		t.Fatalf("operator Quarantine = %v", err)
	}
	if _, err := authorizeAndBindCommand(sys, snap, board.Tick{}, ""); err != nil {
		t.Fatalf("system Tick = %v", err)
	}
	if _, err := authorizeAndBindCommand(sys, snap, nil, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil command = %v, want ErrInvalid", err)
	}

	if err := validateBoardSQLBounds(snap); err != nil {
		t.Fatalf("valid validateBoardSQLBounds = %v", err)
	}
	overVer := snap
	overVer.Version = math.MaxInt64 + 1
	if err := validateBoardSQLBounds(overVer); !errors.Is(err, ErrConflict) {
		t.Fatalf("overflow version = %v", err)
	}
	overLease := snap
	overLease.Lease = &board.Lease{Generation: math.MaxInt64 + 1}
	if err := validateBoardSQLBounds(overLease); !errors.Is(err, ErrConflict) {
		t.Fatalf("overflow lease generation = %v", err)
	}
	overWaiter := snap
	overWaiter.Queue = []board.Waiter{{Sequence: math.MaxInt64 + 1}}
	if err := validateBoardSQLBounds(overWaiter); !errors.Is(err, ErrConflict) {
		t.Fatalf("overflow waiter seq = %v", err)
	}

	if !queueContains(snap.Queue, wID) || queueContains(snap.Queue, "missing") {
		t.Fatal("unexpected queueContains result")
	}
	if boardPriority(board.ClassHuman) != "human" || boardPriority(board.ClassCI) != "ci" || boardPriority(board.ClassAI) != "agent" {
		t.Fatal("unexpected boardPriority values")
	}
	if !liveBoardPhase(board.Active) || liveBoardPhase(board.Ready) || ceilSeconds(1500*time.Millisecond) != 2 || nullTime(time.Time{}) != nil {
		t.Fatal("unexpected board projection helpers")
	}
	if !principalNamesOneReadableActor("user@example.test") || principalNamesOneReadableActor("bad\x00actor") {
		t.Fatal("unexpected principalNamesOneReadableActor")
	}
	if !executorErrorATextColumnCanHold("ok") || executorErrorATextColumnCanHold("bad\x00err") {
		t.Fatal("unexpected executorErrorATextColumnCanHold")
	}
	if !exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: 0, Steps: []LocalStepInput{{ExitCode: 0}}}) ||
		exitCodesNameAChildThatRan(LocalRunInput{ChildExitCode: -2}) {
		t.Fatal("unexpected exitCodesNameAChildThatRan")
	}
	if !argumentsAJSONBColumnCanHold([]string{"board=ek-ra8d2"}) || argumentsAJSONBColumnCanHold([]string{"bad\x00"}) {
		t.Fatal("unexpected argumentsAJSONBColumnCanHold")
	}
	if !namesATextColumnCanHold("zig-abi") || namesATextColumnCanHold("bad\x00name") {
		t.Fatal("unexpected namesATextColumnCanHold")
	}
}

func FuzzStoreDurationAndBoardID(f *testing.F) {
	f.Add("ek-ra8d2", int64(5000000000), int64(10), "succeeded", true)
	f.Add("", int64(-1), int64(0), "preempted", false)
	f.Add("bad/id", int64(999999999999), int64(1), "unknown", false)

	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, boardID string, durNS, spanSec int64, state string, evidence bool) {
		if spanSec < 0 {
			spanSec = 0
		}
		if spanSec > 86400*365 {
			spanSec = 86400 * 365
		}
		t1 := t0.Add(time.Duration(spanSec) * time.Second)
		_ = checkLocalDurationFitsStamps("fuzz", durNS, t0, t1)
		_ = checkRecordedStepDuration(StepInput{StartedAt: t0, EndedAt: t1, DurationNS: durNS})
		_ = validBoardID(boardID)
		_ = ValidID(boardID)
		_ = validHILTerminalState(state)
		_ = KnownRunState(state)
		_ = TerminalRunState(state)
		_ = principalNamesOneReadableActor(boardID)
		_ = namesATextColumnCanHold(boardID)
		_ = taskResultForHIL(BoardHILCompletion{Result: state, EvidenceComplete: evidence}, !evidence)
	})
}
