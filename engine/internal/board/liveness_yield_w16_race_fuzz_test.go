// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHolderLivenessObserveAndExplain(t *testing.T) {
	if got := (HolderLiveness{}).Explain(); got != "board is not held" {
		t.Fatalf("unheld Explain = %q", got)
	}
	fresh := HolderLiveness{Held: true, Holder: "ci-1", Silence: 5 * time.Second}
	if got := fresh.Explain(); !strings.Contains(got, "ci-1") || !strings.Contains(got, "last reported") {
		t.Fatalf("fresh Explain = %q", got)
	}
	overdue := HolderLiveness{Held: true, Holder: "ci-1", Silence: 2 * time.Minute, Overdue: true}
	if got := overdue.Explain(); !strings.Contains(got, "has not reported") {
		t.Fatalf("overdue Explain = %q", got)
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	snap := Snapshot{BoardID: "ek-ra8d2", Phase: Ready, Generation: 1}
	if _, err := ObserveHolderLiveness(snap, time.Time{}, 10*time.Second); err == nil {
		t.Fatal("expected error for zero observation time")
	}
	if _, err := ObserveHolderLiveness(snap, now, 0); err == nil {
		t.Fatal("expected error for zero interval")
	}
	if _, err := ObserveHolderLiveness(snap, now, MaxHeartbeatInterval+time.Second); err == nil {
		t.Fatal("expected error for oversize interval")
	}
	if live, err := ObserveHolderLiveness(snap, now, 10*time.Second); err != nil || live.Held {
		t.Fatalf("idle ObserveHolderLiveness = (%+v, %v)", live, err)
	}

	held := Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          Active,
		Generation:     2,
		AgentHighWater: 2,
		Lease: &Lease{
			ID:                "lease-1",
			WaiterID:          "waiter-1",
			Holder:            "ci-1",
			Class:             ClassCI,
			Reason:            "hil",
			Generation:        2,
			GrantedAt:         now.Add(-20 * time.Second),
			RequestedDuration: 5 * time.Minute,
			DeadlineVersion:   1,
			ExpiresAt:         now.Add(-20 * time.Second).Add(5 * time.Minute),
			LastHeartbeatAt:   now.Add(-5 * time.Second),
		},
	}
	live, err := ObserveHolderLiveness(held, now, 10*time.Second)
	if err != nil || !live.Held || !live.Beat || live.Overdue {
		t.Fatalf("held fresh ObserveHolderLiveness = (%+v, %v)", live, err)
	}
	liveLate, err := ObserveHolderLiveness(held, now.Add(2*time.Minute), 10*time.Second)
	if err != nil || !liveLate.Overdue {
		t.Fatalf("held overdue ObserveHolderLiveness = (%+v, %v)", liveLate, err)
	}
}

func TestDeadlineFenceCanStartSegmentAndYieldPlanHelpers(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fence := DeadlineFence{Generation: 3, Version: 1, Until: now.Add(60 * time.Second)}

	if err := fence.CanStartSegment(0, now, 10*time.Second, 5*time.Second); err == nil {
		t.Fatal("expected error for zero generation")
	}
	if err := fence.CanStartSegment(2, now, 10*time.Second, 5*time.Second); err == nil {
		t.Fatal("expected stale generation error")
	}
	if err := fence.CanStartSegment(3, now.Add(61*time.Second), 10*time.Second, 5*time.Second); err == nil {
		t.Fatal("expected expired deadline error")
	}
	if err := fence.CanStartSegment(3, now, 58*time.Second, 5*time.Second); err == nil {
		t.Fatal("expected insufficient remaining time error")
	}
	if err := fence.CanStartSegment(3, now, 30*time.Second, 10*time.Second); err != nil {
		t.Fatalf("valid CanStartSegment = %v", err)
	}

	unknownPlan := YieldPlan{Estimate: HandoffEstimate{Cohort: YieldCohort{BoardID: "b1", FixtureRevision: "r1", TaskName: "t1"}}}
	if unknownPlan.ShownTarget() != 0 || unknownPlan.Overdue(now) || !strings.Contains(unknownPlan.Explain(now), "handoff ETA unknown") {
		t.Fatalf("unexpected unknown YieldPlan behavior: %+v", unknownPlan)
	}

	cohort := YieldCohort{BoardID: "b1", BoardModel: "ek-ra8d2", FixtureRevision: "r1", TaskName: "t1", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}
	bounds := DeclaredHandoffBounds{SafeStepBound: 10 * time.Second, RestoreProbeBound: 5 * time.Second}
	samples := []YieldSample{
		{Cohort: cohort, LeaseID: "l1", WaiterID: "w1", RequestedAt: now.Add(-60 * time.Second), NeutralAt: now.Add(-50 * time.Second)},
		{Cohort: cohort, LeaseID: "l2", WaiterID: "w2", RequestedAt: now.Add(-40 * time.Second), NeutralAt: now.Add(-20 * time.Second), SafetyOverrun: true},
		{Cohort: cohort, LeaseID: "l3", WaiterID: "w3", ExclusionReason: "aborted"},
		{Cohort: YieldCohort{BoardID: "other"}, LeaseID: "l4", WaiterID: "w4", RequestedAt: now.Add(-30 * time.Second), NeutralAt: now.Add(-25 * time.Second)},
	}
	est, err := estimateHandoff(cohort, bounds, samples, now)
	if err != nil || est.Target <= 0 || est.Provenance(now) == "" {
		t.Fatalf("estimateHandoff = (%+v, %v)", est, err)
	}
	knownPlan := YieldPlan{
		Estimate:          est,
		Outstanding:       true,
		ExpectedNeutralAt: now.Add(-time.Second),
	}
	if knownPlan.ShownTarget() != est.Target || !knownPlan.Overdue(now) || knownPlan.Explain(now) == "" {
		t.Fatalf("unexpected known YieldPlan behavior: %+v", knownPlan)
	}
}

func TestBoardYieldValidationNearestRankAndConcurrentLiveness(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if got := sampleAge(now, time.Time{}); got != 0 {
		t.Fatalf("zero sampleAge = %v", got)
	}
	if got := sampleAge(now, now.Add(time.Minute)); got != 0 {
		t.Fatalf("future sampleAge = %v", got)
	}
	if got := sampleAge(now, now.Add(-45*time.Second)); got != 45*time.Second {
		t.Fatalf("past sampleAge = %v", got)
	}
	sorted := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}
	if got := nearestRank(sorted, 0.0); got != 5*time.Second {
		t.Fatalf("nearestRank(0) = %v", got)
	}
	if got := nearestRank(sorted, 1.5); got != 20*time.Second {
		t.Fatalf("nearestRank(1.5) = %v", got)
	}
	for _, bad := range []YieldSample{
		{ExclusionReason: strings.Repeat("x", maxExclusionBytes+1)},
		{RequestedAt: now},
		{RequestedAt: now, NeutralAt: now},
		{RequestedAt: now, NeutralAt: now.Add(MaxClockOffset + time.Minute)},
	} {
		if err := validateYieldSample(bad, now); err == nil {
			t.Errorf("validateYieldSample(%+v) = nil, want error", bad)
		}
	}

	held := Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          Active,
		Generation:     2,
		AgentHighWater: 2,
		Lease: &Lease{
			ID: "l1", WaiterID: "w1", Holder: "ci-1", Class: ClassCI, Reason: "hil",
			Generation: 2, GrantedAt: now.Add(-10 * time.Second), RequestedDuration: 5 * time.Minute,
			DeadlineVersion: 1, ExpiresAt: now.Add(-10 * time.Second).Add(5 * time.Minute),
		},
	}
	fence := DeadlineFence{Generation: 2, Version: 1, Until: now.Add(60 * time.Second)}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Validate(held); err != nil {
				t.Errorf("concurrent Validate: %v", err)
			}
			if _, err := ObserveHolderLiveness(held, now, 10*time.Second); err != nil {
				t.Errorf("concurrent ObserveHolderLiveness: %v", err)
			}
			if err := fence.CanStartSegment(2, now, 10*time.Second, 5*time.Second); err != nil {
				t.Errorf("concurrent CanStartSegment: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzBoardValidateAndLiveness(f *testing.F) {
	f.Add("ek-ra8d2", "ci-1", int64(15), int64(30), "aborted")
	f.Add("", "holder", int64(-5), int64(0), "")
	f.Add("b1", "", int64(9999), int64(5), strings.Repeat("z", 200))

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, boardID, holder string, silenceSec, intervalSec int64, excl string) {
		snap := Snapshot{BoardID: boardID, Phase: Ready, Generation: 1}
		_ = Validate(snap)
		_, _ = ObserveHolderLiveness(snap, now, time.Duration(intervalSec)*time.Second)
		_ = (HolderLiveness{Held: holder != "", Holder: holder, Silence: time.Duration(silenceSec) * time.Second, Overdue: silenceSec > intervalSec}).Explain()
		_ = sampleAge(now, now.Add(-time.Duration(silenceSec)*time.Second))
		_ = validateYieldSample(YieldSample{
			RequestedAt:     now.Add(-time.Duration(silenceSec) * time.Second),
			NeutralAt:       now,
			ExclusionReason: excl,
		}, now)
	})
}
