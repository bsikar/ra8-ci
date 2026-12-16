// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"testing"
	"time"
)

func TestStarHILLeaseExpiryAndRecoveryLifecycle(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	snap := Snapshot{BoardID: "ek-ra8d2", Phase: Ready}

	// Enqueue CI job on star and acknowledge grant.
	snap, evs, err := Apply(snap, Enqueue{
		Actor: "ci-hil",
		Waiter: Waiter{
			ID:       "waiter-1",
			LeaseID:  "lease-1",
			Holder:   "star-hil",
			Class:    ClassCI,
			Reason:   "ek-ra8d2 smoke",
			Duration: 10 * time.Minute,
			Sequence: 1,
			QueuedAt: t0,
		},
	}, t0)
	if err != nil || snap.Phase != GrantPending || snap.Generation != 1 || len(evs) == 0 {
		t.Fatalf("Enqueue failed: snap=%+v err=%v", snap, err)
	}

	snap, _, err = Apply(snap, AcknowledgeGrant{
		Actor:               "board-agent-star",
		LeaseID:             "lease-1",
		Generation:          1,
		InstalledGeneration: 1,
	}, t0.Add(2*time.Second))
	if err != nil || snap.Phase != Active || snap.AgentHighWater != 1 {
		t.Fatalf("AcknowledgeGrant failed: snap=%+v err=%v", snap, err)
	}

	// Enqueue second waiter while lease-1 is active.
	snap, _, err = Apply(snap, Enqueue{
		Actor: "ci-hil",
		Waiter: Waiter{
			ID:       "waiter-2",
			LeaseID:  "lease-2",
			Holder:   "star-hil-2",
			Class:    ClassCI,
			Reason:   "queued smoke",
			Duration: 10 * time.Minute,
			Sequence: 2,
			QueuedAt: t0.Add(3 * time.Second),
		},
	}, t0.Add(3*time.Second))
	if err != nil {
		t.Fatalf("second Enqueue error = %v", err)
	}

	// Holder stops beating after grant; past HeartbeatGraceBeats*interval -> Overdue,
	// yet lease remains active until ExpiresAt.
	livenessGrace, err := ObserveHolderLiveness(snap, t0.Add(2*time.Minute), time.Minute)
	if err != nil || !livenessGrace.Held || livenessGrace.Overdue {
		t.Fatalf("expected held non-overdue within grace, got %+v (err=%v)", livenessGrace, err)
	}
	livenessOverdue, err := ObserveHolderLiveness(snap, t0.Add(4*time.Minute), time.Minute)
	if err != nil || !livenessOverdue.Held || !livenessOverdue.Overdue {
		t.Fatalf("expected overdue after 4m silence with 1m interval, got %+v (err=%v)", livenessOverdue, err)
	}

	// Lease expires at t0+10m -> Tick moves board to RecoveryRequired.
	expiredAt := t0.Add(10 * time.Minute)
	snap, evs, err = Apply(snap, Tick{Actor: "server"}, expiredAt)
	if err != nil || snap.Phase != RecoveryRequired {
		t.Fatalf("Tick after expiry: phase=%s err=%v", snap.Phase, err)
	}
	if len(evs) == 0 || evs[0].Kind != LeaseExpired {
		t.Fatalf("expected LeaseExpired event, got %+v", evs)
	}

	// Operator begins recovery and completes with neutral receipt, advancing generation if agent high-water is higher,
	// and automatically grants waiter-2.
	snap, _, err = Apply(snap, BeginRecovery{
		Actor:  "operator",
		PlanID: "plan-star-1",
		Reason: "reclaim crashed star holder",
	}, expiredAt.Add(time.Minute))
	if err != nil || snap.Phase != Recovering {
		t.Fatalf("BeginRecovery failed: phase=%s err=%v", snap.Phase, err)
	}

	snap, _, err = Apply(snap, CompleteRecovery{
		Actor:          "operator",
		NeutralReceipt: "neutral-receipt-ok",
		AgentHighWater: 2,
	}, expiredAt.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("CompleteRecovery failed: %v", err)
	}
	if snap.Phase != GrantPending || snap.Lease == nil || snap.Lease.ID != "lease-2" || snap.Generation != 3 {
		t.Fatalf("expected queued waiter-2 granted at generation 3, got phase=%s gen=%d lease=%+v", snap.Phase, snap.Generation, snap.Lease)
	}
}

func TestStarHILAgentUnavailableAndGenerationRegressionQuarantines(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 5, 0, 0, 0, time.UTC)
	snap := Snapshot{BoardID: "fpb-ra8e1", Phase: Recovering, Generation: 3, AgentHighWater: 2}

	// Agent unavailable during recovery quarantines the board.
	qSnap, evs, err := Apply(snap, AgentUnavailable{Actor: "board-agent", Reason: "usb disconnect"}, t0)
	if err != nil || qSnap.Phase != Quarantined || len(evs) != 1 || evs[0].Kind != BoardQuarantined {
		t.Fatalf("expected Quarantined on AgentUnavailable during recovery, got phase=%s evs=%+v err=%v", qSnap.Phase, evs, err)
	}

	// Restored DB behind agent high-water quarantines on ObserveAgentGeneration.
	restored := Snapshot{BoardID: "fpb-ra4t1", Phase: Ready, Generation: 2, AgentHighWater: 2}
	obsSnap, evs, err := Apply(restored, ObserveAgentGeneration{Actor: "board-agent", HighWater: 5}, t0)
	if err != nil || obsSnap.Phase != Quarantined || obsSnap.AgentHighWater != 5 {
		t.Fatalf("expected Quarantined when agent high-water exceeds DB generation, got %+v evs=%+v err=%v", obsSnap, evs, err)
	}
}
