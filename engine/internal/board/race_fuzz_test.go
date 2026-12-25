// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"sync"
	"testing"
	"time"
)

func sampleCohort(boardID string) YieldCohort {
	return YieldCohort{
		BoardID:         boardID,
		BoardModel:      "ek-ra8d2",
		FixtureRevision: "rev-2026-12",
		TaskName:        "hil-smoke",
		CatalogDigest:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
}

func TestBoardFullLifecycleHeartbeatYieldAndRecovery(t *testing.T) {
	boardID := "ek-ra8d2-01"
	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	s, err := New(boardID)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := New(""); !IsCode(err, InvalidArgument) {
		t.Fatalf("New empty err = %v, want InvalidArgument", err)
	}

	// Enqueue AI waiter -> Tick -> AcknowledgeGrant.
	s, _, err = Apply(s, Enqueue{
		Actor: "ai-1",
		Waiter: Waiter{
			ID:       "w-ai",
			LeaseID:  "l-ai",
			Holder:   "ai-1",
			Class:    ClassAI,
			Reason:   "agent work",
			Duration: 15 * time.Minute,
		},
	}, t0)
	if err != nil {
		t.Fatalf("Enqueue AI: %v", err)
	}
	if err := Validate(s); err != nil {
		t.Fatalf("Validate after Enqueue: %v", err)
	}

	s, _, err = Apply(s, Tick{Actor: "scheduler"}, t0.Add(time.Second))
	if err != nil || s.Phase != GrantPending || s.Lease == nil {
		t.Fatalf("Tick grant: phase=%s lease=%v err=%v", s.Phase, s.Lease, err)
	}
	gen := s.Lease.Generation
	s, _, err = Apply(s, AcknowledgeGrant{
		Actor:               "board-agent",
		LeaseID:             "l-ai",
		Generation:          gen,
		InstalledGeneration: gen,
	}, t0.Add(2*time.Second))
	if err != nil || s.Phase != Active {
		t.Fatalf("AcknowledgeGrant: phase=%s err=%v", s.Phase, err)
	}

	// CanStartSegment + HolderHeartbeat + ObserveHolderLiveness + Extend + DeadlineFence.
	tok := Token{BoardID: boardID, LeaseID: "l-ai", Generation: gen}
	if err := CanStartSegment(s, tok, t0.Add(5*time.Second), time.Minute, 10*time.Second); err != nil {
		t.Fatalf("CanStartSegment valid: %v", err)
	}
	if err := CanStartSegment(s, Token{BoardID: boardID, LeaseID: "l-ai", Generation: gen + 1}, t0.Add(5*time.Second), time.Minute, 10*time.Second); !IsCode(err, StaleGeneration) {
		t.Fatalf("CanStartSegment stale err = %v, want StaleGeneration", err)
	}

	hbCmd := HolderHeartbeat{Actor: "ai-1", LeaseID: "l-ai", Generation: gen}
	if !EventFreeCommand(hbCmd) {
		t.Fatal("HolderHeartbeat must report EventFreeCommand == true")
	}
	s, _, err = Apply(s, hbCmd, t0.Add(10*time.Second))
	if err != nil {
		t.Fatalf("HolderHeartbeat: %v", err)
	}
	liveness, err := ObserveHolderLiveness(s, t0.Add(12*time.Second), 30*time.Second)
	if err != nil || liveness.Overdue {
		t.Fatalf("ObserveHolderLiveness fresh = %+v, err=%v", liveness, err)
	}
	liveness, err = ObserveHolderLiveness(s, t0.Add(5*time.Minute), 30*time.Second)
	if err != nil || !liveness.Overdue {
		t.Fatalf("ObserveHolderLiveness stale = %+v, err=%v", liveness, err)
	}

	fence, err := SeedDeadline(gen, s.Lease.DeadlineVersion, s.Lease.ExpiresAt, t0.Add(10*time.Second), MaxClockOffset)
	if err != nil {
		t.Fatalf("SeedDeadline: %v", err)
	}
	s, _, err = Apply(s, Extend{
		Actor:      "ai-1",
		LeaseID:    "l-ai",
		Generation: gen,
		NewExpiry:  s.Lease.ExpiresAt.Add(5 * time.Minute),
		Reason:     "more time",
	}, t0.Add(15*time.Second))
	if err != nil {
		t.Fatalf("Extend: %v", err)
	}
	if _, err := RefreshDeadline(fence, gen, s.Lease.DeadlineVersion, s.Lease.ExpiresAt, t0.Add(15*time.Second), MaxClockOffset, true); err != nil {
		t.Fatalf("RefreshDeadline: %v", err)
	}

	// Higher-priority Human waiter -> PlanYield -> RequestYield -> BeginDrain -> Release + YieldSampleFor.
	s, _, err = Apply(s, Enqueue{
		Actor: "human-1",
		Waiter: Waiter{
			ID:       "w-human",
			LeaseID:  "l-human",
			Holder:   "human-1",
			Class:    ClassHuman,
			Reason:   "interactive debug",
			Duration: 30 * time.Minute,
		},
	}, t0.Add(20*time.Second))
	if err != nil {
		t.Fatalf("Enqueue Human: %v", err)
	}
	cohort := sampleCohort(boardID)
	bounds := DeclaredHandoffBounds{SafeStepBound: 20 * time.Second, RestoreProbeBound: 10 * time.Second}
	plan, err := PlanYield(s, "w-human", YieldAutomatic, cohort, bounds, nil, t0.Add(21*time.Second))
	if err != nil || !plan.Known() {
		t.Fatalf("PlanYield: plan=%+v err=%v", plan, err)
	}
	s, _, err = Apply(s, RequestYield{
		Actor:       "human-1",
		WaiterID:    "w-human",
		ShownTarget: plan.Estimate.Target,
		Cohort:      cohort,
	}, t0.Add(22*time.Second))
	if err != nil || s.Phase != YieldRequested {
		t.Fatalf("RequestYield: phase=%s err=%v", s.Phase, err)
	}
	s, _, err = Apply(s, BeginDrain{Actor: "ai-1", LeaseID: "l-ai", Generation: gen}, t0.Add(25*time.Second))
	if err != nil || s.Phase != Draining {
		t.Fatalf("BeginDrain: phase=%s err=%v", s.Phase, err)
	}
	beforeRelease := s
	s, evs, err := Apply(s, Release{
		Actor:          "ai-1",
		LeaseID:        "l-ai",
		Generation:     gen,
		NeutralReceipt: "verified-receipt-digest",
	}, t0.Add(30*time.Second))
	if err != nil || s.Phase != GrantPending {
		t.Fatalf("Release with queued waiter: phase=%s err=%v", s.Phase, err)
	}
	sample, recorded, err := YieldSampleFor(beforeRelease, evs, cohort, plan.Estimate.Target)
	if err != nil || !recorded || !sample.Completed() {
		t.Fatalf("YieldSampleFor: sample=%+v recorded=%v err=%v", sample, recorded, err)
	}

	// Enqueue a third waiter and withdraw via CancelWaiter, then exercise recovery + rollback quarantine.
	s, _, err = Apply(s, Enqueue{
		Actor:  "ci-2",
		Waiter: Waiter{ID: "w-ci2", LeaseID: "l-ci2", Holder: "ci-2", Class: ClassCI, Reason: "queued", Duration: 10 * time.Minute},
	}, t0.Add(30*time.Second+500*time.Millisecond))
	if err != nil || len(s.Queue) != 1 {
		t.Fatalf("Enqueue queued waiter: queue=%d err=%v", len(s.Queue), err)
	}
	s, _, err = Apply(s, CancelWaiter{Actor: "ci-2", WaiterID: "w-ci2"}, t0.Add(31*time.Second))
	if err != nil || len(s.Queue) != 0 {
		t.Fatalf("CancelWaiter: queue=%d err=%v", len(s.Queue), err)
	}
	s, _, err = Apply(s, AgentUnavailable{Actor: "monitor", Reason: "usb disconnect"}, t0.Add(32*time.Second))
	if err != nil || s.Phase != RecoveryRequired {
		t.Fatalf("AgentUnavailable: phase=%s err=%v", s.Phase, err)
	}
	s, _, err = Apply(s, BeginRecovery{Actor: "ops", PlanID: "plan-1", Reason: "power cycle"}, t0.Add(33*time.Second))
	if err != nil || s.Phase != Recovering {
		t.Fatalf("BeginRecovery: phase=%s err=%v", s.Phase, err)
	}
	s, _, err = Apply(s, CompleteRecovery{Actor: "ops", NeutralReceipt: "verified-recovery", AgentHighWater: s.Generation}, t0.Add(34*time.Second))
	if err != nil || s.Phase != Ready {
		t.Fatalf("CompleteRecovery: phase=%s err=%v", s.Phase, err)
	}
	s, _, err = Apply(s, ObserveAgentGeneration{Actor: "board-agent", HighWater: s.Generation + 10}, t0.Add(35*time.Second))
	if err != nil || s.Phase != Quarantined {
		t.Fatalf("ObserveAgentGeneration rollback: phase=%s err=%v", s.Phase, err)
	}
	if err := Validate(s); err != nil {
		t.Fatalf("final Validate: %v", err)
	}
}

func TestBoardConcurrentImmutableApply(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	base, err := New("ek-ra8d2-concurrent")
	if err != nil {
		t.Fatal(err)
	}
	base, _, err = Apply(base, Enqueue{
		Actor:  "ci-1",
		Waiter: Waiter{ID: "w1", LeaseID: "l1", Holder: "ci-1", Class: ClassCI, Reason: "test", Duration: 10 * time.Minute},
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	base, _, err = Apply(base, Tick{Actor: "sched"}, t0.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	// Fan out 8 goroutines concurrently applying distinct commands to the same shared Snapshot under -race.
	var wg sync.WaitGroup
	cmds := []Command{
		AcknowledgeGrant{Actor: "agent", LeaseID: "l1", Generation: 1, InstalledGeneration: 1},
		Quarantine{Actor: "ops", Reason: "check"},
		AgentUnavailable{Actor: "mon", Reason: "drop"},
		ObserveAgentGeneration{Actor: "agent", HighWater: 5},
		Tick{Actor: "sched"},
		Enqueue{Actor: "h", Waiter: Waiter{ID: "w2", LeaseID: "l2", Holder: "h", Class: ClassHuman, Reason: "hi", Duration: 5 * time.Minute}},
		CancelWaiter{Actor: "ci-1", WaiterID: "w1"},
		Release{Actor: "ci-1", LeaseID: "l1", Generation: 1, NeutralReceipt: "r"},
	}
	for _, cmd := range cmds {
		wg.Add(1)
		c := cmd
		go func() {
			defer wg.Done()
			next, _, _ := Apply(base, c, t0.Add(2*time.Second))
			if err := Validate(next); err != nil {
				t.Errorf("Validate after concurrent Apply(%T): %v", c, err)
			}
		}()
	}
	wg.Wait()
	if base.Phase != GrantPending || base.Version != 1 {
		t.Fatalf("shared base Snapshot was mutated: phase=%s version=%d", base.Phase, base.Version)
	}
}

func FuzzBoardStateMachineAndYieldValidation(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, "ek-ra8d2", int64(20), int64(10))
	f.Add([]byte{0, 1, 7, 8, 9, 10}, "", int64(-1), int64(0))
	f.Add([]byte{5, 5, 5, 11, 2, 0, 1}, "b", int64(1<<40), int64(1<<40))

	f.Fuzz(func(t *testing.T, ops []byte, boardID string, safeSec, restoreSec int64) {
		_ = ValidateYieldCohort(YieldCohort{
			BoardID: boardID, BoardModel: "m", FixtureRevision: "r", TaskName: "t", CatalogDigest: "d",
		})
		_ = validateHandoffBounds(DeclaredHandoffBounds{
			SafeStepBound:     time.Duration(safeSec) * time.Second,
			RestoreProbeBound: time.Duration(restoreSec) * time.Second,
		})

		s, err := New("fuzz-board")
		if err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
		limit := len(ops)
		if limit > 32 {
			limit = 32
		}
		for i := 0; i < limit; i++ {
			now = now.Add(time.Second)
			var cmd Command
			switch ops[i] % 12 {
			case 0:
				cmd = Enqueue{Actor: "a", Waiter: Waiter{ID: "w1", LeaseID: "l1", Holder: "a", Class: ClassAI, Reason: "r", Duration: 5 * time.Minute}}
			case 1:
				cmd = Tick{Actor: "sched"}
			case 2:
				cmd = AcknowledgeGrant{Actor: "agent", LeaseID: "l1", Generation: s.Generation, InstalledGeneration: s.Generation}
			case 3:
				cmd = HolderHeartbeat{Actor: "a", LeaseID: "l1", Generation: s.Generation}
			case 4:
				cmd = Enqueue{Actor: "h", Waiter: Waiter{ID: "w2", LeaseID: "l2", Holder: "h", Class: ClassHuman, Reason: "r", Duration: 5 * time.Minute}}
			case 5:
				cmd = RequestYield{Actor: "h", WaiterID: "w2"}
			case 6:
				cmd = BeginDrain{Actor: "a", LeaseID: "l1", Generation: s.Generation}
			case 7:
				cmd = Release{Actor: "a", LeaseID: "l1", Generation: s.Generation, NeutralReceipt: "ok"}
			case 8:
				cmd = Quarantine{Actor: "ops", Reason: "q"}
			case 9:
				cmd = BeginRecovery{Actor: "ops", PlanID: "p1", Reason: "rec"}
			case 10:
				cmd = CompleteRecovery{Actor: "ops", NeutralReceipt: "ok", AgentHighWater: s.Generation}
			case 11:
				cmd = ObserveAgentGeneration{Actor: "agent", HighWater: s.Generation + 1}
			}
			next, _, _ := Apply(s, cmd, now)
			if err := Validate(next); err != nil {
				t.Fatalf("step %d (%T) produced invalid snapshot: %v", i, cmd, err)
			}
			s = next
		}
	})
}
