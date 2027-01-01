// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"testing"
	"time"
)

func TestHaltPreservedHumanHandoffPolicy(t *testing.T) {
	t0 := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	t.Run("CI to human_inspect allowed, then Human to Ready strictly denies halt_preserved_human", func(t *testing.T) {
		snap, err := New("ek-ra8d2")
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		// CI takes board and agent acknowledges.
		snap, _, err = Apply(snap, Enqueue{Actor: "ci-bot", Waiter: Waiter{
			ID: "w-ci", LeaseID: "l-ci", Holder: "ci-bot", Class: ClassCI,
			Reason: "hil suite", Duration: 10 * time.Minute,
		}}, t0)
		if err != nil {
			t.Fatalf("enqueue CI: %v", err)
		}
		snap, _, err = Apply(snap, AcknowledgeGrant{
			Actor: "agent-1", LeaseID: "l-ci", Generation: 1, InstalledGeneration: 1,
		}, t0.Add(time.Second))
		if err != nil {
			t.Fatalf("ack CI: %v", err)
		}
		if HaltPreservedHandoffEligible(snap) {
			t.Fatal("board without human_inspect waiter must not be eligible")
		}

		// Human inspector queues with halt_preserved_human.
		snap, _, err = Apply(snap, Enqueue{Actor: "alice", Waiter: Waiter{
			ID: "w-hum", LeaseID: "l-hum", Holder: "alice", Class: ClassHuman,
			Reason: "inspect failure", Duration: 20 * time.Minute,
			RestorePolicy: RestorePolicyHaltPreservedHuman,
		}}, t0.Add(2*time.Second))
		if err != nil {
			t.Fatalf("enqueue human_inspect: %v", err)
		}
		if snap.Phase != YieldRequested {
			t.Fatalf("phase = %s, want yield_requested", snap.Phase)
		}
		if !HaltPreservedHandoffEligible(snap) {
			t.Fatal("CI -> human_inspect must be eligible")
		}

		// CI drains and releases with halt_preserved_human + signed receipt.
		snap, _, err = Apply(snap, BeginDrain{
			Actor: "ci-bot", LeaseID: "l-ci", Generation: 1,
		}, t0.Add(3*time.Second))
		if err != nil {
			t.Fatalf("begin drain: %v", err)
		}
		if !HaltPreservedHandoffEligible(snap) {
			t.Fatal("Draining CI -> human_inspect must remain eligible")
		}
		snap, _, err = Apply(snap, Release{
			Actor: "ci-bot", LeaseID: "l-ci", Generation: 1,
			NeutralReceipt: "sha256:halt-receipt",
			RestorePolicy:  RestorePolicyHaltPreservedHuman,
		}, t0.Add(4*time.Second))
		if err != nil {
			t.Fatalf("halt_preserved_human CI->Human release: %v", err)
		}
		if snap.Phase != GrantPending || snap.Lease == nil || snap.Lease.ID != "l-hum" {
			t.Fatalf("expected grant_pending for human_inspect, got phase=%s lease=%+v", snap.Phase, snap.Lease)
		}
		if snap.Lease.RestorePolicy != RestorePolicyHaltPreservedHuman {
			t.Fatalf("granted lease RestorePolicy = %q, want %q", snap.Lease.RestorePolicy, RestorePolicyHaltPreservedHuman)
		}

		// Agent acknowledges human lease.
		snap, _, err = Apply(snap, AcknowledgeGrant{
			Actor: "agent-1", LeaseID: "l-hum", Generation: 2, InstalledGeneration: 2,
		}, t0.Add(5*time.Second))
		if err != nil {
			t.Fatalf("ack human: %v", err)
		}

		// ClassHuman -> Ready MUST NEVER allow halt_preserved_human.
		if HaltPreservedHandoffEligible(snap) {
			t.Fatal("ClassHuman -> Ready must NEVER be halt_preserved_human eligible")
		}
		_, _, err = Apply(snap, Release{
			Actor: "alice", LeaseID: "l-hum", Generation: 2,
			NeutralReceipt: "sha256:any",
			RestorePolicy:  RestorePolicyHaltPreservedHuman,
		}, t0.Add(6*time.Second))
		if !IsCode(err, Denied) {
			t.Fatalf("Human -> Ready with halt_preserved_human err = %v, want Denied", err)
		}

		// Even with another human_inspect waiter queued, ClassHuman -> ClassHuman is NOT eligible.
		snapWithSecondHuman, _, err := Apply(snap, Enqueue{Actor: "bob", Waiter: Waiter{
			ID: "w-hum2", LeaseID: "l-hum2", Holder: "bob", Class: ClassHuman,
			Reason: "second inspect", Duration: 10 * time.Minute,
			RestorePolicy: RestorePolicyHaltPreservedHuman,
		}}, t0.Add(7*time.Second))
		if err != nil {
			t.Fatalf("enqueue second human: %v", err)
		}
		if HaltPreservedHandoffEligible(snapWithSecondHuman) {
			t.Fatal("ClassHuman -> ClassHuman must NEVER be halt_preserved_human eligible")
		}
		_, _, err = Apply(snapWithSecondHuman, Release{
			Actor: "alice", LeaseID: "l-hum", Generation: 2,
			NeutralReceipt: "sha256:any",
			RestorePolicy:  RestorePolicyHaltPreservedHuman,
		}, t0.Add(8*time.Second))
		if !IsCode(err, Denied) {
			t.Fatalf("Human -> Human with halt_preserved_human err = %v, want Denied", err)
		}

		// ClassHuman -> Ready without neutral receipt falls into RecoveryRequired, never Ready.
		recSnap, _, err := Apply(snap, Release{
			Actor: "alice", LeaseID: "l-hum", Generation: 2,
			NeutralReceipt: "",
		}, t0.Add(9*time.Second))
		if err != nil {
			t.Fatalf("unverified human release returned err: %v", err)
		}
		if recSnap.Phase != RecoveryRequired {
			t.Fatalf("unverified human release phase = %s, want recovery_required", recSnap.Phase)
		}

		// ClassHuman -> Ready with full verified neutral receipt succeeds cleanly.
		readySnap, _, err := Apply(snap, Release{
			Actor: "alice", LeaseID: "l-hum", Generation: 2,
			NeutralReceipt: "sha256:full-neutral-receipt",
		}, t0.Add(10*time.Second))
		if err != nil {
			t.Fatalf("verified full neutral human release: %v", err)
		}
		if readySnap.Phase != Ready || readySnap.Lease != nil {
			t.Fatalf("expected Ready with nil lease, got phase=%s lease=%+v", readySnap.Phase, readySnap.Lease)
		}
	})

	t.Run("AI to human_inspect allowed; cancel clears eligibility", func(t *testing.T) {
		snap, _ := New("fpb-ra8e1")
		snap, _, _ = Apply(snap, Enqueue{Actor: "ai-agent", Waiter: Waiter{
			ID: "w-ai", LeaseID: "l-ai", Holder: "ai-agent", Class: ClassAI,
			Reason: "explore", Duration: 10 * time.Minute,
		}}, t0)
		snap, _, _ = Apply(snap, AcknowledgeGrant{
			Actor: "agent-1", LeaseID: "l-ai", Generation: 1, InstalledGeneration: 1,
		}, t0.Add(time.Second))
		snap, _, err := Apply(snap, Enqueue{Actor: "alice", Waiter: Waiter{
			ID: "w-hum", LeaseID: "l-hum", Holder: "alice", Class: ClassHuman,
			Reason: "inspect AI", Duration: 15 * time.Minute,
			RestorePolicy: RestorePolicyHaltPreservedHuman,
		}}, t0.Add(2*time.Second))
		if err != nil {
			t.Fatalf("enqueue human_inspect over AI: %v", err)
		}
		if !HaltPreservedHandoffEligible(snap) {
			t.Fatal("AI -> human_inspect must be eligible")
		}
		// Cancelling the human_inspect waiter removes eligibility immediately.
		snap, _, err = Apply(snap, CancelWaiter{Actor: "alice", WaiterID: "w-hum"}, t0.Add(3*time.Second))
		if err != nil {
			t.Fatalf("cancel waiter: %v", err)
		}
		if HaltPreservedHandoffEligible(snap) {
			t.Fatal("cancelling human_inspect waiter must clear eligibility")
		}
		_, _, err = Apply(snap, Release{
			Actor: "ai-agent", LeaseID: "l-ai", Generation: 1,
			NeutralReceipt: "sha256:halt",
			RestorePolicy:  RestorePolicyHaltPreservedHuman,
		}, t0.Add(4*time.Second))
		if !IsCode(err, Denied) {
			t.Fatalf("release with halt_preserved_human after cancel err = %v, want Denied", err)
		}
	})

	t.Run("invalid restore policies rejected by enqueue, release, and Validate", func(t *testing.T) {
		snap, _ := New("ek-ra8d2")
		if _, _, err := Apply(snap, Enqueue{Actor: "ci-bot", Waiter: Waiter{
			ID: "w-bad", LeaseID: "l-bad", Holder: "ci-bot", Class: ClassCI,
			Reason: "nope", Duration: time.Minute, RestorePolicy: RestorePolicyHaltPreservedHuman,
		}}, t0); !IsCode(err, InvalidArgument) {
			t.Fatalf("CI waiter with halt_preserved_human err = %v, want InvalidArgument", err)
		}
		if _, _, err := Apply(snap, Enqueue{Actor: "alice", Waiter: Waiter{
			ID: "w-bad2", LeaseID: "l-bad2", Holder: "alice", Class: ClassHuman,
			Reason: "nope", Duration: time.Minute, RestorePolicy: "skip_all",
		}}, t0); !IsCode(err, InvalidArgument) {
			t.Fatalf("unknown waiter RestorePolicy err = %v, want InvalidArgument", err)
		}

		// Valid CI active lease, unknown release restore policy.
		snap, _, _ = Apply(snap, Enqueue{Actor: "ci-bot", Waiter: Waiter{
			ID: "w-ci", LeaseID: "l-ci", Holder: "ci-bot", Class: ClassCI,
			Reason: "run", Duration: 5 * time.Minute,
		}}, t0)
		snap, _, _ = Apply(snap, AcknowledgeGrant{
			Actor: "agent-1", LeaseID: "l-ci", Generation: 1, InstalledGeneration: 1,
		}, t0.Add(time.Second))
		if _, _, err := Apply(snap, Release{
			Actor: "ci-bot", LeaseID: "l-ci", Generation: 1,
			NeutralReceipt: "sha256:ok", RestorePolicy: "bogus",
		}, t0.Add(2*time.Second)); !IsCode(err, InvalidArgument) {
			t.Fatalf("unknown release RestorePolicy err = %v, want InvalidArgument", err)
		}

		// Validate rejects corrupted lease or waiter RestorePolicy.
		badLease := clone(snap)
		badLease.Lease.RestorePolicy = RestorePolicyHaltPreservedHuman
		if err := Validate(badLease); err == nil {
			t.Fatal("Validate must reject CI lease with halt_preserved_human")
		}
		badWaiter := clone(snap)
		badWaiter.NextSequence++
		badWaiter.Queue = append(badWaiter.Queue, Waiter{
			ID: "w-corrupt", LeaseID: "l-corrupt", Holder: "ci-bot", Class: ClassCI,
			Reason: "bad", Duration: time.Minute, Sequence: badWaiter.NextSequence,
			QueuedAt: t0, RestorePolicy: RestorePolicyHaltPreservedHuman,
		})
		if err := Validate(badWaiter); err == nil {
			t.Fatal("Validate must reject CI waiter with halt_preserved_human")
		}
	})

	t.Run("NextWaiter priority and FIFO ordering", func(t *testing.T) {
		if _, ok := NextWaiter(nil); ok {
			t.Fatal("empty queue should return ok=false")
		}
		q := []Waiter{
			{ID: "ai-1", Class: ClassAI, Sequence: 1},
			{ID: "ci-2", Class: ClassCI, Sequence: 3},
			{ID: "ci-1", Class: ClassCI, Sequence: 2},
		}
		got, ok := NextWaiter(q)
		if !ok || got.ID != "ci-1" {
			t.Fatalf("NextWaiter = (%+v, %v), want ci-1", got, ok)
		}
	})
}
