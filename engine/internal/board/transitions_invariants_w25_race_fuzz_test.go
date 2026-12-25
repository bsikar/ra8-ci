// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBoardTransitionsContendedExtendAndRecoveryW25(t *testing.T) {
	// Exercise all Command marker methods so interface bindings are covered.
	cmds := []Command{
		Enqueue{}, CancelWaiter{}, AcknowledgeGrant{}, RequestYield{}, BeginDrain{},
		Release{}, Extend{}, AgentUnavailable{}, BeginRecovery{}, CompleteRecovery{},
		Quarantine{}, ObserveAgentGeneration{}, Tick{}, HolderHeartbeat{},
	}
	for _, c := range cmds {
		c.boardCommand()
	}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	snap, err := New("ek-ra8d2-01")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Enqueue invalid argument & idempotency + collisions.
	if _, _, err := Apply(snap, Enqueue{}, now); err == nil {
		t.Fatal("empty Enqueue must fail")
	}
	ciWaiter := Waiter{
		ID: "req-1", LeaseID: "lease-1", Holder: "ci-1", Class: ClassCI,
		Reason: "hil-run", Duration: 10 * time.Minute,
	}
	snap, _, err = Apply(snap, Enqueue{Actor: "ci-1", Waiter: ciWaiter}, now)
	if err != nil || snap.Phase != GrantPending || snap.Lease == nil {
		t.Fatalf("initial Enqueue = (%+v, %v)", snap, err)
	}
	// Idempotent re-enqueue of current grant succeeds without advancing sequence.
	snap2, _, err := Apply(snap, Enqueue{Actor: "ci-1", Waiter: ciWaiter}, now)
	if err != nil || snap2.NextSequence != snap.NextSequence {
		t.Fatalf("idempotent current grant Enqueue = (%+v, %v)", snap2, err)
	}
	// Conflicting request reusing current lease ID fails.
	badReuse := ciWaiter
	badReuse.ID = "req-other"
	if _, _, err := Apply(snap, Enqueue{Actor: "ci-1", Waiter: badReuse}, now); err == nil {
		t.Fatal("reusing active lease ID must fail")
	}

	// Enqueue a queued waiter, verify idempotent re-enqueue and request/lease collisions.
	qWaiter := Waiter{
		ID: "req-q1", LeaseID: "lease-q1", Holder: "ci-2", Class: ClassCI,
		Reason: "hil-next", Duration: 10 * time.Minute,
	}
	snap, _, err = Apply(snap, Enqueue{Actor: "ci-2", Waiter: qWaiter}, now.Add(time.Second))
	if err != nil || len(snap.Queue) != 1 {
		t.Fatalf("queued Enqueue = (%d, %v)", len(snap.Queue), err)
	}
	if _, _, err := Apply(snap, Enqueue{Actor: "ci-2", Waiter: qWaiter}, now.Add(2*time.Second)); err != nil {
		t.Fatalf("idempotent queued Enqueue = %v", err)
	}
	reqColl := qWaiter
	reqColl.LeaseID = "lease-diff"
	if _, _, err := Apply(snap, Enqueue{Actor: "ci-2", Waiter: reqColl}, now.Add(2*time.Second)); err == nil {
		t.Fatal("request ID collision must fail")
	}
	leaseColl := qWaiter
	leaseColl.ID = "req-diff"
	if _, _, err := Apply(snap, Enqueue{Actor: "ci-2", Waiter: leaseColl}, now.Add(2*time.Second)); err == nil {
		t.Fatal("lease ID collision must fail")
	}

	// AcknowledgeGrant: missing actor, wrong installed gen, quarantine on gen > s.Generation, then valid ack.
	if _, _, err := Apply(snap, AcknowledgeGrant{}, now); err == nil {
		t.Fatal("empty AcknowledgeGrant must fail")
	}
	if qSnap, _, err := Apply(snap, AcknowledgeGrant{
		Actor: "agent-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation, InstalledGeneration: 999,
	}, now); err != nil || qSnap.Phase != Quarantined {
		t.Fatalf("AcknowledgeGrant high-gen quarantine = (%v, %v)", qSnap.Phase, err)
	}
	if _, _, err := Apply(snap, AcknowledgeGrant{
		Actor: "agent-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation, InstalledGeneration: 0,
	}, now); err == nil {
		t.Fatal("AcknowledgeGrant mismatched installed gen must fail")
	}
	snap, _, err = Apply(snap, AcknowledgeGrant{
		Actor: "agent-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation, InstalledGeneration: snap.Lease.Generation,
	}, now.Add(2*time.Second))
	if err != nil || snap.Phase != Active {
		t.Fatalf("valid AcknowledgeGrant = (%v, %v)", snap.Phase, err)
	}
	// Idempotent re-ack while Active succeeds.
	if _, _, err := Apply(snap, AcknowledgeGrant{
		Actor: "agent-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation, InstalledGeneration: snap.Lease.Generation,
	}, now.Add(3*time.Second)); err != nil {
		t.Fatalf("idempotent AcknowledgeGrant = %v", err)
	}

	// CanStartSegment & HolderHeartbeat / ObserveHolderLiveness.
	tok := Token{BoardID: snap.BoardID, LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation}
	if err := CanStartSegment(snap, tok, now.Add(4*time.Second), time.Minute, 30*time.Second); err != nil {
		t.Fatalf("CanStartSegment valid = %v", err)
	}
	if err := CanStartSegment(snap, Token{BoardID: snap.BoardID, LeaseID: "wrong", Generation: 1}, now.Add(4*time.Second), time.Minute, 30*time.Second); err == nil {
		t.Fatal("CanStartSegment wrong token must fail")
	}
	if err := CanStartSegment(snap, tok, now.Add(4*time.Second), 0, 0); err == nil {
		t.Fatal("CanStartSegment zero bound must fail")
	}
	if err := CanStartSegment(snap, tok, snap.Lease.ExpiresAt, time.Minute, 30*time.Second); err == nil {
		t.Fatal("CanStartSegment past expiry must fail")
	}
	snap, _, err = Apply(snap, HolderHeartbeat{Actor: "ci-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation}, now.Add(5*time.Second))
	if err != nil || snap.Lease.LastHeartbeatAt.IsZero() {
		t.Fatalf("HolderHeartbeat = (%+v, %v)", snap.Lease, err)
	}
	if _, _, err := Apply(snap, HolderHeartbeat{}, now.Add(6*time.Second)); err == nil {
		t.Fatal("empty HolderHeartbeat must fail")
	}
	live, err := ObserveHolderLiveness(snap, now.Add(6*time.Second), 30*time.Second)
	if err != nil || !live.Held || live.Overdue {
		t.Fatalf("ObserveHolderLiveness fresh = (%+v, %v)", live, err)
	}

	// Higher-priority waiter triggers YieldRequested, then cancelling it clears YieldRequested back to Active!
	humanWaiter := Waiter{
		ID: "req-h1", LeaseID: "lease-h1", Holder: "human-1", Class: ClassHuman,
		Reason: "debug", Duration: 20 * time.Minute,
	}
	snap, _, err = Apply(snap, Enqueue{Actor: "human-1", Waiter: humanWaiter}, now.Add(10*time.Second))
	if err != nil || snap.Phase != YieldRequested {
		t.Fatalf("higher-priority Enqueue = (%v, %v)", snap.Phase, err)
	}

	// Contended extension under higher-priority waiter: 5m allowed, +6m exceeds 10m contended cap!
	snap, _, err = Apply(snap, Extend{
		Actor: "ci-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation,
		NewExpiry: snap.Lease.ExpiresAt.Add(5 * time.Minute), Reason: "wrap-up",
	}, now.Add(12*time.Second))
	if err != nil || snap.Lease.ContendedExtensionUsed != 5*time.Minute {
		t.Fatalf("contended Extend 5m = (%v, %v)", snap.Lease.ContendedExtensionUsed, err)
	}
	if _, _, err := Apply(snap, Extend{
		Actor: "ci-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation,
		NewExpiry: snap.Lease.ExpiresAt.Add(6 * time.Minute), Reason: "too-much",
	}, now.Add(13*time.Second)); err == nil {
		t.Fatal("contended Extend > 10m total must fail")
	}
	if _, _, err := Apply(snap, Extend{
		Actor: "ci-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation,
		NewExpiry: snap.Lease.GrantedAt.Add(classCeiling(ClassCI) + time.Minute), Reason: "over-ceiling",
	}, now.Add(13*time.Second)); err == nil {
		t.Fatal("Extend over class ceiling must fail")
	}

	// Cancel missing waiter fails; cancel humanWaiter clears YieldRequested back to Active.
	if _, _, err := Apply(snap, CancelWaiter{}, now.Add(14*time.Second)); err == nil {
		t.Fatal("empty CancelWaiter must fail")
	}
	if _, _, err := Apply(snap, CancelWaiter{Actor: "human-1", WaiterID: "nonexistent"}, now.Add(14*time.Second)); err == nil {
		t.Fatal("missing CancelWaiter must fail")
	}
	snap, evs, err := Apply(snap, CancelWaiter{Actor: "human-1", WaiterID: humanWaiter.ID}, now.Add(15*time.Second))
	if err != nil || snap.Phase != Active || len(evs) < 2 {
		t.Fatalf("cancel sole higher-priority waiter = (%v, %d evs, %v)", snap.Phase, len(evs), err)
	}

	// Re-enqueue humanWaiter, explicit RequestYield -> BeginDrain -> Release -> grants humanWaiter.
	humanWaiter2 := Waiter{
		ID: "req-h2", LeaseID: "lease-h2", Holder: "human-2", Class: ClassHuman,
		Reason: "debug2", Duration: 20 * time.Minute,
	}
	snap, _, err = Apply(snap, Enqueue{Actor: "human-2", Waiter: humanWaiter2}, now.Add(18*time.Second))
	if err != nil || snap.Phase != YieldRequested {
		t.Fatalf("second higher-priority Enqueue = (%v, %v)", snap.Phase, err)
	}
	snap, _, err = Apply(snap, RequestYield{Actor: "op-1", WaiterID: humanWaiter2.ID}, now.Add(20*time.Second))
	if err != nil || snap.Phase != YieldRequested {
		t.Fatalf("RequestYield = (%v, %v)", snap.Phase, err)
	}
	snap, _, err = Apply(snap, BeginDrain{Actor: "ci-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation}, now.Add(25*time.Second))
	if err != nil || snap.Phase != Draining {
		t.Fatalf("BeginDrain = (%v, %v)", snap.Phase, err)
	}
	snap, _, err = Apply(snap, Release{
		Actor: "ci-1", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation, NeutralReceipt: "rcpt-1",
	}, now.Add(30*time.Second))
	if err != nil || snap.Phase != GrantPending || snap.Lease == nil || snap.Lease.ID != humanWaiter2.LeaseID {
		t.Fatalf("Release -> grantNext = (%+v, %v)", snap, err)
	}

	// ObserveAgentGeneration, AgentUnavailable, BeginRecovery, CompleteRecovery (regression & reconciliation), Quarantine.
	if _, _, err := Apply(snap, ObserveAgentGeneration{}, now.Add(31*time.Second)); err == nil {
		t.Fatal("empty ObserveAgentGeneration must fail")
	}
	snapObs, _, err := Apply(snap, ObserveAgentGeneration{Actor: "agent-1", HighWater: snap.Generation}, now.Add(31*time.Second))
	if err != nil || snapObs.AgentHighWater != snap.Generation {
		t.Fatalf("ObserveAgentGeneration advance = (%+v, %v)", snapObs, err)
	}
	snapQ, _, err := Apply(snapObs, ObserveAgentGeneration{Actor: "agent-1", HighWater: snap.Generation + 5}, now.Add(32*time.Second))
	if err != nil || snapQ.Phase != Quarantined {
		t.Fatalf("ObserveAgentGeneration exceed -> Quarantined = (%v, %v)", snapQ.Phase, err)
	}
	// Idempotent Quarantine.
	if snapQ2, _, err := Apply(snapQ, Quarantine{Actor: "op", Reason: "still bad"}, now.Add(33*time.Second)); err != nil || snapQ2.Phase != Quarantined {
		t.Fatalf("idempotent Quarantine = (%v, %v)", snapQ2.Phase, err)
	}
	// BeginRecovery -> AgentUnavailable during Recovering quarantines; valid CompleteRecovery reconciles generation.
	snapRec, _, err := Apply(snapQ, BeginRecovery{Actor: "op", PlanID: "plan-1", Reason: "recover"}, now.Add(34*time.Second))
	if err != nil || snapRec.Phase != Recovering {
		t.Fatalf("BeginRecovery = (%v, %v)", snapRec.Phase, err)
	}
	snapQAgain, _, err := Apply(snapRec, AgentUnavailable{Actor: "agent-1", Reason: "disconnected"}, now.Add(35*time.Second))
	if err != nil || snapQAgain.Phase != Quarantined {
		t.Fatalf("AgentUnavailable during Recovering = (%v, %v)", snapQAgain.Phase, err)
	}
	// CompleteRecovery with regressed highWater quarantines.
	snapReg, _, err := Apply(snapRec, CompleteRecovery{Actor: "op", AgentHighWater: 0, NeutralReceipt: "rcpt-2"}, now.Add(36*time.Second))
	if err != nil || snapReg.Phase != Quarantined {
		t.Fatalf("regressed CompleteRecovery = (%v, %v)", snapReg.Phase, err)
	}
	// CompleteRecovery advancing server generation succeeds (grants queued qWaiter -> GrantPending).
	snapDone, _, err := Apply(snapRec, CompleteRecovery{Actor: "op", AgentHighWater: snapRec.AgentHighWater + 2, NeutralReceipt: "rcpt-3"}, now.Add(37*time.Second))
	if err != nil || snapDone.Phase != GrantPending || snapDone.Lease == nil || snapDone.Lease.ID != qWaiter.LeaseID {
		t.Fatalf("valid CompleteRecovery = (%+v, %v)", snapDone, err)
	}

	// SeedDeadline & RefreshDeadline & DeadlineFence.CanStartSegment edge cases.
	dl, err := SeedDeadline(1, 1, now.Add(5*time.Minute), now, time.Second)
	if err != nil || !dl.Until.After(now) {
		t.Fatalf("SeedDeadline valid = (%+v, %v)", dl, err)
	}
	if _, err := SeedDeadline(0, 1, now.Add(5*time.Minute), now, time.Second); err == nil {
		t.Fatal("SeedDeadline zero gen must fail")
	}
	if _, err := SeedDeadline(1, 1, now.Add(5*time.Minute), now, MaxClockOffset+time.Second); err == nil {
		t.Fatal("SeedDeadline unbounded offset must fail")
	}
	if _, err := SeedDeadline(1, 1, now.Add(time.Second), now, time.Second); err == nil {
		t.Fatal("SeedDeadline expired conservative must fail")
	}
	dl2, err := RefreshDeadline(dl, 1, 2, now.Add(10*time.Minute), now, time.Second, true)
	if err != nil || !dl2.Until.After(dl.Until) {
		t.Fatalf("RefreshDeadline extension = (%+v, %v)", dl2, err)
	}
	if _, err := RefreshDeadline(dl, 1, 1, now.Add(10*time.Minute), now, time.Second, true); err == nil {
		t.Fatal("RefreshDeadline authorized extension without version bump must fail")
	}
	if dlClamp, err := RefreshDeadline(dl, 1, 1, now.Add(10*time.Minute), now, time.Second, false); err != nil || dlClamp.Until.After(dl.Until) {
		t.Fatalf("RefreshDeadline non-extension must clamp: (%+v, %v)", dlClamp, err)
	}
	if err := dl2.CanStartSegment(1, now, time.Minute, 30*time.Second); err != nil {
		t.Fatalf("DeadlineFence.CanStartSegment valid = %v", err)
	}
}

func TestBoardInvariantsValidateAndYieldEstimationW25(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)

	// Snapshot structural invariants in Validate() and invariants.go.
	if err := Validate(Snapshot{}); err == nil {
		t.Fatal("empty BoardID must fail Validate")
	}
	readyWithQueue := Snapshot{
		BoardID: "ek-ra8d2-01", Phase: Ready,
		Queue: []Waiter{{ID: "w1", LeaseID: "l1", Holder: "h", Class: ClassCI, Reason: "r", Duration: time.Minute, Sequence: 1, QueuedAt: now}},
	}
	if err := Validate(readyWithQueue); err == nil {
		t.Fatal("Ready with queued waiters must fail Validate")
	}

	baseActive := Snapshot{
		BoardID: "ek-ra8d2-01", Phase: Active, Generation: 2, AgentHighWater: 2, Version: 3, NextSequence: 2,
		Lease: &Lease{
			ID: "l1", WaiterID: "w1", Holder: "ci", Class: ClassCI, Reason: "hil",
			Generation: 2, GrantedAt: now, ExpiresAt: now.Add(10 * time.Minute),
			RequestedDuration: 10 * time.Minute, DeadlineVersion: 1,
		},
		Queue: []Waiter{
			{ID: "w-human", LeaseID: "l-human", Holder: "dev", Class: ClassHuman, Reason: "urgent", Duration: 10 * time.Minute, Sequence: 2, QueuedAt: now.Add(time.Second)},
		},
	}
	if err := Validate(baseActive); err != nil {
		t.Fatalf("Validate(baseActive) = %v", err)
	}

	// Spent contended budget at DeadlineVersion == 1.
	badBudgetV1 := baseActive
	lCopy := *baseActive.Lease
	lCopy.ContendedExtensionUsed = time.Minute
	badBudgetV1.Lease = &lCopy
	if err := Validate(badBudgetV1); err == nil {
		t.Fatal("contended budget at v1 must fail Validate")
	}

	// Spent contended budget > extendedDistance at v2.
	badBudgetOver := baseActive
	lCopy2 := *baseActive.Lease
	lCopy2.DeadlineVersion = 2
	lCopy2.ExpiresAt = now.Add(11 * time.Minute)
	lCopy2.ContendedExtensionUsed = 2 * time.Minute
	badBudgetOver.Lease = &lCopy2
	if err := Validate(badBudgetOver); err == nil {
		t.Fatal("contended budget > extendedDistance must fail Validate")
	}

	// Out-of-order queue sequences.
	badQueueOrder := baseActive
	badQueueOrder.Queue = []Waiter{
		{ID: "w2", LeaseID: "l2", Holder: "h", Class: ClassCI, Reason: "r", Duration: time.Minute, Sequence: 5, QueuedAt: now},
		{ID: "w3", LeaseID: "l3", Holder: "h", Class: ClassCI, Reason: "r", Duration: time.Minute, Sequence: 3, QueuedAt: now},
	}
	if err := Validate(badQueueOrder); err == nil {
		t.Fatal("out-of-order queue sequences must fail Validate")
	}

	// YieldRequestedAt set while Active.
	badYieldStamp := baseActive
	lCopy3 := *baseActive.Lease
	lCopy3.YieldRequestedAt = now.Add(time.Second)
	badYieldStamp.Lease = &lCopy3
	if err := Validate(badYieldStamp); err == nil {
		t.Fatal("YieldRequestedAt in Active phase must fail Validate")
	}

	// Cohort naming another board rejected.
	badCohortBoard := baseActive
	badCohortBoard.Phase = YieldRequested
	lCopy4 := *baseActive.Lease
	lCopy4.YieldRequestedAt = now.Add(time.Second)
	lCopy4.HandoffCohort = YieldCohort{BoardID: "other-board", BoardModel: "EK-RA8D2", FixtureRevision: "rev-1", TaskName: "hil-test", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}
	badCohortBoard.Lease = &lCopy4
	if err := Validate(badCohortBoard); err == nil {
		t.Fatal("HandoffCohort naming another board must fail Validate")
	}

	// estimateHandoff, Provenance, YieldSampleFor, PlanYield, duplicate lease admission.
	cohort := YieldCohort{BoardID: "ek-ra8d2-01", BoardModel: "EK-RA8D2", FixtureRevision: "rev-1", TaskName: "hil-test", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}
	bounds := DeclaredHandoffBounds{SafeStepBound: 20 * time.Second, RestoreProbeBound: 10 * time.Second}

	if _, err := estimateHandoff(cohort, bounds, nil, time.Time{}); err == nil {
		t.Fatal("zero now must fail estimateHandoff")
	}
	estDecl, err := estimateHandoff(cohort, bounds, nil, now)
	if err != nil || estDecl.Source != handoffFromDeclaredBounds || !strings.Contains(estDecl.Provenance(now), "declared bounds") {
		t.Fatalf("declared estimate = (%+v, %v)", estDecl, err)
	}

	// Build enough history samples + 1 censored + 1 stale + 1 other cohort + 1 overrun.
	var samples []YieldSample
	for i := 0; i < MinimumHandoffSamples+2; i++ {
		lat := time.Duration(40+i*5) * time.Second
		samples = append(samples, YieldSample{
			Cohort:        cohort,
			LeaseID:       "lease-hist-" + string(rune('a'+i)),
			RequestedAt:   now.Add(-time.Hour - lat),
			NeutralAt:     now.Add(-time.Hour),
			SafetyOverrun: i == 0,
		})
	}
	samples = append(samples,
		YieldSample{Cohort: YieldCohort{BoardID: "other", BoardModel: "EK-RA8D2", FixtureRevision: "rev-1", TaskName: "t", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}, LeaseID: "other-1", RequestedAt: now.Add(-2 * time.Minute), NeutralAt: now.Add(-time.Minute)},
		YieldSample{Cohort: cohort, LeaseID: "censored-1", RequestedAt: now.Add(-2 * time.Minute), NeutralAt: now.Add(-time.Minute), ExclusionReason: "recovery"},
		YieldSample{Cohort: cohort, LeaseID: "stale-1", RequestedAt: now.Add(-MaxHandoffSampleAge - 2*time.Hour), NeutralAt: now.Add(-MaxHandoffSampleAge - time.Hour)},
	)
	estHist, err := estimateHandoff(cohort, bounds, samples, now)
	if err != nil || estHist.Source != handoffFromHistory || estHist.Censored != 1 || estHist.Stale != 1 || estHist.Overruns != 1 {
		t.Fatalf("history estimate = (%+v, %v)", estHist, err)
	}
	if !strings.Contains(estHist.Provenance(now), "from p") {
		t.Fatalf("history Provenance = %q", estHist.Provenance(now))
	}

	// Duplicate lease ID in samples must be rejected.
	dupSamples := append(append([]YieldSample(nil), samples...), samples[0])
	if _, err := estimateHandoff(cohort, bounds, dupSamples, now); err == nil {
		t.Fatal("duplicate LeaseID in samples must fail")
	}

	// PlanYield (operator & automatic + undeclared bounds) & YieldSampleFor end-to-end.
	if _, err := PlanYield(baseActive, "w-human", YieldDispatch("bogus"), cohort, bounds, samples, now.Add(time.Minute)); err == nil {
		t.Fatal("unknown YieldDispatch must fail")
	}
	if _, err := PlanYield(baseActive, "w-human", YieldAutomatic, cohort, DeclaredHandoffBounds{}, samples, now.Add(time.Minute)); err == nil {
		t.Fatal("YieldAutomatic without declared bounds must fail")
	}
	opUnknownPlan, err := PlanYield(baseActive, "w-human", YieldOperator, cohort, DeclaredHandoffBounds{}, samples, now.Add(time.Minute))
	if err != nil || opUnknownPlan.Estimate.Source != handoffUnknown {
		t.Fatalf("YieldOperator unknown bounds = (%+v, %v)", opUnknownPlan, err)
	}

	plan, err := PlanYield(baseActive, "w-human", YieldAutomatic, cohort, bounds, samples, now.Add(time.Minute))
	if err != nil || plan.Estimate.Target <= 0 {
		t.Fatalf("PlanYield = (%+v, %v)", plan, err)
	}
	reqCmd := RequestYield{Actor: "op-1", WaiterID: "w-human", ShownTarget: plan.Estimate.Target, Cohort: cohort}
	afterYield, _, err := Apply(baseActive, reqCmd, now.Add(time.Minute))
	if err != nil || afterYield.Phase != YieldRequested || afterYield.Lease.HandoffTarget != plan.Estimate.Target {
		t.Fatalf("Apply(RequestYield) = (%+v, %v)", afterYield, err)
	}
	// PlanYield while YieldRequested adopts shown promise; wrong cohort rejected.
	if _, err := PlanYield(afterYield, "w-human", YieldAutomatic, YieldCohort{BoardID: "ek-ra8d2-01", BoardModel: "EK-RA8D2", FixtureRevision: "rev-2", TaskName: "hil-test", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}, bounds, samples, now.Add(90*time.Second)); err == nil {
		t.Fatal("PlanYield with mismatched promised cohort must fail")
	}
	afterDrain, _, err := Apply(afterYield, BeginDrain{Actor: "ci", LeaseID: "l1", Generation: 2}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("BeginDrain: %v", err)
	}
	_, relEvs, err := Apply(afterDrain, Release{Actor: "ci", LeaseID: "l1", Generation: 2, NeutralReceipt: "r1"}, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("Release: %v", err)
	}
	ys, recorded, err := YieldSampleFor(afterDrain, relEvs, cohort, plan.Estimate.Target)
	if err != nil || !recorded || ys.Latency() != 2*time.Minute {
		t.Fatalf("YieldSampleFor = (%+v, %v, %v)", ys, recorded, err)
	}
	if _, _, err := YieldSampleFor(afterDrain, relEvs, cohort, plan.Estimate.Target+time.Second); err == nil {
		t.Fatal("contradictory shownTarget must fail YieldSampleFor")
	}

	// 8-goroutine -race stress on Apply + Validate + estimateHandoff + PlanYield.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if err := Validate(baseActive); err != nil {
				t.Errorf("worker %d Validate: %v", id, err)
			}
			if _, err := estimateHandoff(cohort, bounds, samples, now); err != nil {
				t.Errorf("worker %d estimateHandoff: %v", id, err)
			}
			if _, err := PlanYield(baseActive, "w-human", YieldAutomatic, cohort, bounds, samples, now.Add(time.Minute)); err != nil {
				t.Errorf("worker %d PlanYield: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzBoardStateMachineAndEstimateW25(f *testing.F) {
	f.Add(uint8(0), 60, 30, 120)
	f.Add(uint8(1), 0, -5, 10)
	f.Add(uint8(2), 600, 300, 3600)
	f.Add(uint8(3), 10, 10, 5)

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cohort := YieldCohort{BoardID: "ek-ra8d2-01", BoardModel: "EK-RA8D2", FixtureRevision: "rev-1", TaskName: "hil-test", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)}

	f.Fuzz(func(t *testing.T, op uint8, safeSec, restoreSec, durSec int) {
		snap, err := New("ek-ra8d2-01")
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if durSec > 0 && durSec < 36000 {
			w := Waiter{ID: "r1", LeaseID: "l1", Holder: "h1", Class: ClassCI, Reason: "fuzz", Duration: time.Duration(durSec) * time.Second}
			if next, _, err := Apply(snap, Enqueue{Actor: "h1", Waiter: w}, now); err == nil {
				if err := Validate(next); err != nil {
					t.Fatalf("Apply produced invalid snapshot: %v", err)
				}
				snap = next
			}
		}
		switch op % 4 {
		case 0:
			if snap.Lease != nil {
				if next, _, err := Apply(snap, AcknowledgeGrant{Actor: "ag", LeaseID: snap.Lease.ID, Generation: snap.Lease.Generation, InstalledGeneration: snap.Lease.Generation}, now.Add(time.Second)); err == nil {
					if err := Validate(next); err != nil {
						t.Fatalf("AcknowledgeGrant produced invalid snapshot: %v", err)
					}
				}
			}
		case 1:
			_, _, _ = Apply(snap, Quarantine{Actor: "op", Reason: "fuzz"}, now.Add(time.Second))
		case 2:
			_, _, _ = Apply(snap, AgentUnavailable{Actor: "ag", Reason: "fuzz"}, now.Add(time.Second))
		case 3:
			_, _, _ = Apply(snap, Tick{Actor: "srv"}, now.Add(time.Hour))
		}
		bounds := DeclaredHandoffBounds{
			SafeStepBound:     time.Duration(safeSec) * time.Second,
			RestoreProbeBound: time.Duration(restoreSec) * time.Second,
		}
		_, _ = estimateHandoff(cohort, bounds, nil, now)
		_, _ = SeedDeadline(1, 1, now.Add(time.Duration(durSec)*time.Second), now, time.Second)
	})
}
