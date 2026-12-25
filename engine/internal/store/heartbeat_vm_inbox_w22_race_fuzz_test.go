// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
)

func TestStoreBoardHeartbeatWriteAndLivenessOnlyRace(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	lID, _ := NewID()
	before := board.Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          board.Active,
		Version:        4,
		Generation:     2,
		AgentHighWater: 2,
		NextSequence:   2,
		Lease: &board.Lease{
			ID:              lID,
			Holder:          "h1",
			Generation:      2,
			LastHeartbeatAt: t0,
			ExpiresAt:       t0.Add(10 * time.Minute),
		},
		Queue: []board.Waiter{{ID: "w1", Sequence: 1}},
	}

	// Event-bearing transitions
	afterTrans := before
	afterTrans.Version = 5
	if w, err := boardWriteFor(before, afterTrans, board.Tick{}, []board.Event{{Kind: "ev"}}); err != nil || w != writeTransition {
		t.Fatalf("event transition = (%v, %v)", w, err)
	}
	if _, err := boardWriteFor(before, before, board.Tick{}, []board.Event{{Kind: "ev"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("event without version advance = %v, want ErrConflict", err)
	}

	// No-op same version
	if w, err := boardWriteFor(before, before, board.Tick{}, nil); err != nil || w != writeNothing {
		t.Fatalf("noop write = (%v, %v)", w, err)
	}

	// Event-free liveness beat
	afterBeat := before
	afterBeat.Version = 5
	beatLease := *before.Lease
	beatLease.LastHeartbeatAt = t0.Add(5 * time.Second)
	afterBeat.Lease = &beatLease
	if w, err := boardWriteFor(before, afterBeat, board.HolderHeartbeat{}, nil); err != nil || w != writeLiveness {
		t.Fatalf("valid liveness beat = (%v, %v)", w, err)
	}

	// Non-event-free command advancing without events
	if _, err := boardWriteFor(before, afterBeat, board.Tick{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("non-event-free version advance = %v", err)
	}

	// livenessOnly refusals
	noLease := afterBeat
	noLease.Lease = nil
	if err := livenessOnly(before, noLease); !errors.Is(err, ErrConflict) {
		t.Fatalf("nil lease livenessOnly = %v", err)
	}
	sameBeat := before
	sameBeat.Version = 5
	if err := livenessOnly(before, sameBeat); !errors.Is(err, ErrConflict) {
		t.Fatalf("non-advancing beat livenessOnly = %v", err)
	}
	changedLease := afterBeat
	modLease := *afterBeat.Lease
	modLease.ExpiresAt = modLease.ExpiresAt.Add(time.Minute)
	changedLease.Lease = &modLease
	if err := livenessOnly(before, changedLease); !errors.Is(err, ErrConflict) {
		t.Fatalf("mutated lease livenessOnly = %v", err)
	}
	changedPhase := afterBeat
	changedPhase.Phase = board.Draining
	if err := livenessOnly(before, changedPhase); !errors.Is(err, ErrConflict) {
		t.Fatalf("mutated phase livenessOnly = %v", err)
	}
	changedQueue := afterBeat
	changedQueue.Queue = []board.Waiter{{ID: "w2", Sequence: 1}}
	if err := livenessOnly(before, changedQueue); !errors.Is(err, ErrConflict) {
		t.Fatalf("mutated queue livenessOnly = %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w, err := boardWriteFor(before, afterBeat, board.HolderHeartbeat{}, nil); err != nil || w != writeLiveness {
				t.Errorf("concurrent boardWriteFor = (%v, %v)", w, err)
			}
		}()
	}
	wg.Wait()
}

func TestStoreRunValidationInboxVMOpsAndSweepRace(t *testing.T) {
	sha40 := strings.Repeat("a", 40)
	sha64 := strings.Repeat("b", 64)
	resID, _ := NewID()
	goodRun := CreateRunInput{
		Trigger:        "pull_request",
		ActorID:        "actor-1",
		Repository:     "bsikar/ra8-ci",
		Branch:         "main",
		CommitSHA:      sha40,
		SnapshotSHA256: sha64,
		CatalogSHA256:  sha64,
		IdempotencyKey: "idem-1",
		RequestSHA256:  sha64,
		Tasks: []TaskInput{
			{
				Key:             "zig-abi",
				Name:            "zig-abi",
				Tier:            "required",
				Scope:           "safe-local-read-only",
				DeadlineSeconds: 300,
				ReservationID:   resID,
			},
		},
	}
	if err := validateRun(goodRun); err != nil {
		t.Fatalf("valid validateRun = %v", err)
	}
	for i, mutate := range []func(*CreateRunInput){
		func(r *CreateRunInput) { r.Trigger = "" },
		func(r *CreateRunInput) { r.CommitSHA = "short" },
		func(r *CreateRunInput) { r.IdempotencyKey = "k"; r.RequestSHA256 = "" },
		func(r *CreateRunInput) { r.Tasks = nil },
		func(r *CreateRunInput) {
			r.Tasks = []TaskInput{{Key: "k", Name: "n", Tier: "bogus", Scope: "hil", DeadlineSeconds: 10}}
		},
		func(r *CreateRunInput) {
			r.Tasks = []TaskInput{{Key: "k", Name: "n", Tier: "required", Scope: "bogus", DeadlineSeconds: 10}}
		},
		func(r *CreateRunInput) {
			r.Tasks = []TaskInput{{Key: "k", Name: "n", Tier: "required", Scope: "hil", DeadlineSeconds: 0}}
		},
	} {
		cand := goodRun
		mutate(&cand)
		if err := validateRun(cand); !errors.Is(err, ErrInvalid) {
			t.Errorf("badRun[%d] validateRun = %v, want ErrInvalid", i, err)
		}
	}

	for _, sc := range []string{"safe-local-read-only", "safe-local-write-working-tree", "runner", "linux-vm", "windows-vm", "hil"} {
		if !validScope(sc) {
			t.Errorf("validScope(%q) = false", sc)
		}
	}
	if validScope("arbitrary") {
		t.Fatal("unknown scope accepted")
	}

	// GitHub inbox message validation
	goodMsg := GitHubMessage{
		Repository: "bsikar/ra8-ci",
		ScaleSetID: "5",
		SessionID:  "sess-1",
		MessageID:  "msg-1",
		Payload:    json.RawMessage(`{"type":"JobAssigned"}`),
	}
	if !validMessage(goodMsg) {
		t.Fatal("valid GitHubMessage rejected")
	}
	for _, bad := range []GitHubMessage{
		{ScaleSetID: "", SessionID: "s", MessageID: "m", Payload: json.RawMessage(`{}`)},
		{ScaleSetID: "5", SessionID: "", MessageID: "m", Payload: json.RawMessage(`{}`)},
		{ScaleSetID: "5", SessionID: "s", MessageID: "", Payload: json.RawMessage(`{}`)},
		{ScaleSetID: "5", SessionID: "s", MessageID: "m", Payload: json.RawMessage(`[]`)},
	} {
		if validMessage(bad) {
			t.Errorf("invalid GitHubMessage accepted: %+v", bad)
		}
	}

	// Runner VM operations & reservation state helpers
	if !currentOperationIs(sql.NullString{String: "op-1", Valid: true}, "op-1") ||
		currentOperationIs(sql.NullString{String: "op-1", Valid: false}, "op-1") ||
		currentOperationIs(sql.NullString{String: "op-2", Valid: true}, "op-1") {
		t.Fatal("unexpected currentOperationIs")
	}
	for _, tc := range []struct {
		kind, from, wantFrom, wantTo string
		ok                           bool
	}{
		{"clone", "reserved", "reserved", "cloning", true},
		{"start", "stopped", "stopped", "starting", true},
		{"stop", "draining", "draining", "stopping", true},
		{"destroy", "stopped", "stopped", "deleting", true},
		{"clone", "stopped", "reserved", "cloning", false},
		{"bogus", "reserved", "", "", false},
	} {
		f, to, ok := runnerVMOperationStates(tc.kind, tc.from)
		if f != tc.wantFrom || to != tc.wantTo || ok != tc.ok {
			t.Errorf("runnerVMOperationStates(%q,%q) = (%q,%q,%v)", tc.kind, tc.from, f, to, ok)
		}
	}
	if reapedTaskState(true) != "scheduled" || reapedTaskState(false) != "lost" {
		t.Fatal("unexpected reapedTaskState")
	}

	// Segment keys, sweep args, yield history args
	if !validSegmentKey("flash-step_1") || validSegmentKey("") || validSegmentKey(" padded ") || validSegmentKey("bad\nkey") {
		t.Fatal("unexpected validSegmentKey")
	}
	if !validSegmentID(resID) || validSegmentID("not-uuid") {
		t.Fatal("unexpected validSegmentID")
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if args, err := expiredLeaseArgs(now, 0); err != nil || len(args) != 2 {
		t.Fatalf("expiredLeaseArgs(0) = (%v, %v)", args, err)
	}
	if _, err := expiredLeaseArgs(time.Time{}, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expiredLeaseArgs(zero) = %v", err)
	}
	if _, err := expiredLeaseArgs(now, -1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expiredLeaseArgs(-1) = %v", err)
	}

	cohort := board.YieldCohort{
		BoardID: "ek-ra8d2", BoardModel: "ek-ra8d2", FixtureRevision: "rev-1",
		TaskName: "hil-smoke", CatalogDigest: sha64, ImageSHA256: sha64,
	}
	if !yieldHistoryCutoff(now).Before(now) {
		t.Fatal("yieldHistoryCutoff should precede now")
	}
	if args, err := yieldHistoryArgs(cohort, now); err != nil || len(args) != 8 {
		t.Fatalf("yieldHistoryArgs valid = (%v, %v)", args, err)
	}
	if _, err := yieldHistoryArgs(cohort, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("yieldHistoryArgs zero now = %v", err)
	}
	if _, err := yieldHistoryArgs(board.YieldCohort{}, now); err == nil {
		t.Fatal("yieldHistoryArgs invalid cohort should fail")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = validateRun(goodRun)
			_ = validMessage(goodMsg)
			_, _ = yieldHistoryArgs(cohort, now)
		}()
	}
	wg.Wait()
}

func FuzzStoreMessageScopeAndSegmentW22(f *testing.F) {
	f.Add("safe-local-read-only", "flash-1", "0195b6a0-0000-7000-8000-000000000001", "5", `{"ok":true}`)
	f.Add("bad-scope", "bad\nkey", "not-uuid", "", `[]`)
	f.Add("", "", "", "", "")

	f.Fuzz(func(t *testing.T, scope, segKey, segID, ssID, payload string) {
		_ = validScope(scope)
		if validSegmentKey(segKey) && (segKey == "" || len(segKey) > 128 || strings.TrimSpace(segKey) != segKey) {
			t.Fatalf("validSegmentKey accepted invalid %q", segKey)
		}
		_ = validSegmentID(segID)
		_ = validMessage(GitHubMessage{
			ScaleSetID: ssID,
			SessionID:  segKey,
			MessageID:  segID,
			Payload:    json.RawMessage(payload),
		})
	})
}
