// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
	"github.com/bsikar/ra8-ci/engine/internal/source"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func w21ValidHILTask(boardID string) catalog.Task {
	return catalog.Task{
		Name:            "hil-ek-ra8d2-w21",
		Version:         1,
		Tier:            "required",
		Scope:           "hil",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      catalog.ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 180,
		BoardPolicy:     "exclusive",
		Steps: []catalog.Step{
			{Name: "observe", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}},
		},
		Outputs: []string{},
		Retry:   catalog.RetryPolicy{MaxAttempts: 1},
		HIL: &catalog.HILTask{
			BoardID:             boardID,
			BoardModel:          "EK-RA8D2",
			ManifestPath:        "examples/ek_ra8d2/hil.conf",
			ProgramFamily:       "demo",
			ObservationStep:     "observe",
			Mode:                "alive",
			FlashRestoreSeconds: 30,
			Artifact: catalog.HILArtifact{
				FromTask: "build-ek-ra8d2",
				Path:     "examples/ek_ra8d2/build/ek_ra8d2.elf",
			},
		},
	}
}

func w21ValidHILAssignment(boardID string) store.BoardHILAssignment {
	task := w21ValidHILTask(boardID)
	profileSHA := strings.Repeat("a", 64)
	snapSHA := strings.Repeat("b", 64)
	catSHA := strings.Repeat("c", 64)
	commitSHA := strings.Repeat("d", 40)
	return store.BoardHILAssignment{
		Attempt: store.Attempt{
			ID:        "0195f000-0000-7000-8000-000000000201",
			TaskID:    "0195f000-0000-7000-8000-000000000202",
			AttemptNo: 1,
			State:     "running",
		},
		Task:            task,
		Args:            []string{},
		RunID:           "0195f000-0000-7000-8000-000000000203",
		Repository:      "bsikar/ra8-firmware",
		Branch:          "dev",
		CommitSHA:       commitSHA,
		SnapshotSHA256:  snapSHA,
		SourceAlgorithm: source.Algorithm,
		CatalogSHA256:   catSHA,
		HILTiming: &store.HILTimingEvidence{
			Workload: hilspec.Workload{
				ManifestPath:    task.HIL.ManifestPath,
				BoardModel:      task.HIL.BoardModel,
				FixtureRevision: "rev-1",
				ProfileSHA256:   profileSHA,
				ProgramFamily:   task.HIL.ProgramFamily,
				Mode:            hilspec.Mode(task.HIL.Mode),
			},
			Decision: hilspec.Decision{
				ValidityWindow:    30 * time.Second,
				FlashRestoreBound: 30 * time.Second,
				SafetyMaximum:     120 * time.Second,
				Source:            "observed",
				Samples:           6,
				RejectedRows:      0,
			},
		},
	}
}

func TestBoardClientHILClaimCompleteAndObservationsW21(t *testing.T) {
	boardID := "ek-ra8d2-01"
	reqID := "0195f000-0000-7000-8000-000000000210"
	leaseID := "0195f000-0000-7000-8000-000000000211"
	validAssign := w21ValidHILAssignment(boardID)
	task := validAssign.Task
	profileSHA := validAssign.HILTiming.Workload.ProfileSHA256

	if err := catalog.ValidateTask(task); err != nil {
		t.Fatalf("fixture ValidateTask: %v", err)
	}
	// validHILTimingAssignment matrix.
	if validHILTimingAssignment(nil, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("nil evidence must be rejected")
	}
	if !validHILTimingAssignment(validAssign.HILTiming, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("valid observed timing must pass")
	}
	defaultEv := *validAssign.HILTiming
	defaultEv.Decision.Source = "default"
	defaultEv.Decision.Samples = 4
	if !validHILTimingAssignment(&defaultEv, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("valid default timing (<5 samples) must pass")
	}
	defaultEv.Decision.Samples = 5
	if validHILTimingAssignment(&defaultEv, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("default timing with >=5 samples must fail")
	}
	obsLow := *validAssign.HILTiming
	obsLow.Decision.Source = "observed-capped"
	obsLow.Decision.Samples = 4
	if validHILTimingAssignment(&obsLow, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("observed-capped with <5 samples must fail")
	}
	unknownSrc := *validAssign.HILTiming
	unknownSrc.Decision.Source = "manual"
	if validHILTimingAssignment(&unknownSrc, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("unknown timing source must fail")
	}
	subSec := *validAssign.HILTiming
	subSec.Decision.ValidityWindow = 1500 * time.Millisecond
	if validHILTimingAssignment(&subSec, *task.HIL, task.DeadlineSeconds) {
		t.Fatal("non-second ValidityWindow must fail")
	}

	var claimMode atomic.Int32
	var obsMode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/hil-attempts/claim":
			switch claimMode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(map[string]any{"assignment": nil})
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{"assignment": validAssign})
			case 2:
				bad := validAssign
				bad.SourceAlgorithm = "bogus-alg"
				_ = json.NewEncoder(w).Encode(map[string]any{"assignment": bad})
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/hil-attempts/"+validAssign.Attempt.ID+"/complete":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/hil-observations":
			wl := validAssign.HILTiming.Workload
			switch obsMode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"task_name": task.Name,
					"workload":  wl,
					"observations": []hilspec.HistoricalObservation{
						{Workload: wl, Duration: 12 * time.Second, Succeeded: true, EvidenceComplete: true},
					},
				})
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"task_name":    "wrong-task",
					"workload":     wl,
					"observations": []hilspec.HistoricalObservation{},
				})
			case 2:
				badWl := wl
				badWl.ProfileSHA256 = strings.ToUpper(profileSHA)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"task_name": task.Name,
					"workload":  wl,
					"observations": []hilspec.HistoricalObservation{
						{Workload: badWl, Duration: 5 * time.Second},
					},
				})
			case 3:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"task_name": task.Name,
					"workload":  wl,
					"observations": []hilspec.HistoricalObservation{
						{Workload: wl, Duration: 0},
					},
				})
			default:
				w.WriteHeader(http.StatusBadGateway)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestBoardClient(t, srv)
	ctx := context.Background()
	validFacts := json.RawMessage(`{"load_kind":"linux_load1"}`)

	// ClaimNextHILAttempt input validation failures.
	if _, err := client.ClaimNextHILAttempt(ctx, "bad board", leaseID, "h", 2, 1024, 0.5, validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("bad boardID err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, "bad-lease", "h", 2, 1024, 0.5, validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("bad leaseID err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "", 2, 1024, 0.5, validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("empty host err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "h", 0, 1024, 0.5, validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("cores=0 err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "h", 2, 0, 0.5, validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("ram=0 err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "h", 2, 1024, math.NaN(), validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("NaN load err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "h", 2, 1024, math.Inf(1), validFacts); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Inf load err = %v", err)
	}
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "h", 2, 1024, 0.5, json.RawMessage(`[]`)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("non-object hostFacts err = %v", err)
	}

	// ClaimNextHILAttempt empty queue, valid assignment, tampered assignment, server error.
	claimMode.Store(0)
	if got, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "host-a", 4, 4096, 0.25, validFacts); err != nil || got != nil {
		t.Fatalf("empty queue claim = (%+v, %v)", got, err)
	}
	claimMode.Store(1)
	if got, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "host-a", 4, 4096, 0.25, validFacts); err != nil || got == nil || got.Attempt.ID != validAssign.Attempt.ID {
		t.Fatalf("valid claim = (%+v, %v)", got, err)
	}
	claimMode.Store(2)
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "host-a", 4, 4096, 0.25, validFacts); err == nil {
		t.Fatal("tampered assignment must be rejected")
	}
	claimMode.Store(3)
	if _, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "host-a", 4, 4096, 0.25, validFacts); err == nil {
		t.Fatal("500 claim must return error")
	}

	// CompleteHILAttempt validation + happy path.
	tok := LeaseToken{
		BoardID: boardID, RequestID: reqID, LeaseID: leaseID, Generation: 3,
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute), Version: 4,
	}
	comp := store.BoardHILCompletion{
		AttemptID: validAssign.Attempt.ID, LeaseID: leaseID, Generation: 3,
		Result: "passed", EvidenceComplete: true,
	}
	if err := client.CompleteHILAttempt(ctx, tok, validAssign, comp); err != nil {
		t.Fatalf("CompleteHILAttempt valid = %v", err)
	}
	badComp := comp
	badComp.Generation = 99
	if err := client.CompleteHILAttempt(ctx, tok, validAssign, badComp); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CompleteHILAttempt gen mismatch = %v", err)
	}
	badTok := tok
	badTok.Generation = 0
	if err := client.CompleteHILAttempt(ctx, badTok, validAssign, comp); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("CompleteHILAttempt gen=0 = %v", err)
	}

	// HILObservations validation + happy path + mismatch rejections.
	nonHIL := task
	nonHIL.Scope = "runner"
	if _, _, err := client.HILObservations(ctx, boardID, nonHIL); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("HILObservations non-hil = %v", err)
	}
	obsMode.Store(0)
	wl, rows, err := client.HILObservations(ctx, boardID, task)
	if err != nil || wl.BoardModel != "EK-RA8D2" || len(rows) != 1 {
		t.Fatalf("HILObservations valid = (%+v, %d, %v)", wl, len(rows), err)
	}
	for _, mode := range []int32{1, 2, 3, 4} {
		obsMode.Store(mode)
		if _, _, err := client.HILObservations(ctx, boardID, task); err == nil {
			t.Fatalf("HILObservations mode=%d expected error", mode)
		}
	}

	// 8-goroutine -race concurrent HIL claim + complete + observations.
	claimMode.Store(1)
	obsMode.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			switch id % 3 {
			case 0:
				if a, err := client.ClaimNextHILAttempt(ctx, boardID, leaseID, "host-race", 4, 4096, 0.1, validFacts); err != nil || a == nil {
					t.Errorf("worker %d ClaimNextHILAttempt = (%v, %v)", id, a, err)
				}
			case 1:
				if err := client.CompleteHILAttempt(ctx, tok, validAssign, comp); err != nil {
					t.Errorf("worker %d CompleteHILAttempt = %v", id, err)
				}
			case 2:
				if _, rows, err := client.HILObservations(ctx, boardID, task); err != nil || len(rows) != 1 {
					t.Errorf("worker %d HILObservations = (%d, %v)", id, len(rows), err)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestBoardClientConflictRetriesAndPollPathsW21(t *testing.T) {
	boardID := "ek-ra8d2-01"
	reqID := "0195f000-0000-7000-8000-000000000220"
	leaseID := "0195f000-0000-7000-8000-000000000221"
	attemptID := "0195f000-0000-7000-8000-000000000222"
	chalID := "0195f000-0000-7000-8000-000000000223"

	var phase atomic.Int32 // 0=Queued, 1=GrantPending, 2=Active, 3=YieldRequested, 4=Draining, 5=Recovering, 6=Quarantined
	var conflictOnce sync.Map
	conflictThenOK := func(key string) bool {
		_, loaded := conflictOnce.LoadOrStore(key, true)
		return !loaded
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := phase.Load()
		snap := activeSnapshot(boardID, reqID, leaseID, 7, board.Active)
		switch cur {
		case 0:
			snap.Phase = board.Active
			snap.Lease.ID = "0195f000-0000-7000-8000-000000000299"
			snap.Lease.WaiterID = "0195f000-0000-7000-8000-000000000298"
			snap.Queue = []board.Waiter{{
				ID: reqID, LeaseID: leaseID, Holder: "agent-2", Class: board.ClassCI,
				Reason: "hil-wait", QueuedAt: time.Now().UTC().Add(-time.Second),
				Duration: 5 * time.Minute, Sequence: 1,
			}}
		case 1:
			snap.Phase = board.GrantPending
			snap.AgentHighWater = 6
		case 2:
			snap.Phase = board.Active
		case 3:
			snap.Phase = board.YieldRequested
			snap.Lease.YieldRequestedAt = time.Now().UTC()
		case 4:
			snap.Phase = board.Draining
			snap.Lease.YieldRequestedAt = time.Now().UTC()
		case 5:
			snap.Phase = board.Recovering
			snap.Lease = nil
		case 6:
			snap.Phase = board.Quarantined
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID:
			_ = json.NewEncoder(w).Encode(snap)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/waiters/"+reqID+"/cancel":
			if conflictThenOK("cancel") {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"stale","retryable":true}`))
				return
			}
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: snap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/agent/ack":
			if conflictThenOK("ack") {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"stale","retryable":true}`))
				return
			}
			snap.Phase = board.Active
			snap.AgentHighWater = 7
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: snap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/agent/observe":
			if conflictThenOK("observe") {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"stale","retryable":true}`))
				return
			}
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: snap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/checkpoint":
			if conflictThenOK("checkpoint") {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"stale","retryable":true}`))
				return
			}
			snap.Phase = board.Draining
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: snap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/neutral-challenge":
			if conflictThenOK("chal") {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"stale","retryable":true}`))
				return
			}
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			purpose, _ := req["purpose"].(string)
			planID := ""
			if purpose == "recovery" {
				planID = "0195f000-0000-7000-8000-000000000224"
			}
			_ = json.NewEncoder(w).Encode(store.NeutralChallenge{
				ID: chalID, BoardID: boardID, SnapshotVersion: snap.Version, Purpose: purpose,
				LeaseID: leaseID, Generation: 7, RecoveryPlanID: planID, Nonce: "nonce-123",
				ProfileSHA256: strings.Repeat("e", 64), FixtureRevision: "rev-1",
				ExpiresAt: time.Now().UTC().Add(time.Minute),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/recovery/complete":
			if conflictThenOK("rec-complete") {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"conflict","detail":"stale","retryable":true}`))
				return
			}
			snap.Phase = board.Ready
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: snap})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/artifact":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","detail":"missing","retryable":false}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestBoardClient(t, srv)
	ctx := context.Background()
	ticket := Ticket{BoardID: boardID, RequestID: reqID, LeaseID: leaseID}
	tok := LeaseToken{
		BoardID: boardID, RequestID: reqID, LeaseID: leaseID, Generation: 7,
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute), Version: 8,
	}

	// Cancel: conflict retry -> ok; and ErrAlreadyGranted when active.
	phase.Store(0)
	if err := client.Cancel(ctx, ticket); err != nil {
		t.Fatalf("Cancel conflict-retry = %v", err)
	}
	phase.Store(2)
	if err := client.Cancel(ctx, ticket); !errors.Is(err, ErrAlreadyGranted) {
		t.Fatalf("Cancel granted = %v, want ErrAlreadyGranted", err)
	}

	// AcknowledgeGrant: GrantPending -> conflict retry -> Active, Quarantined -> errRecoveryRequired.
	phase.Store(1)
	if res, err := client.AcknowledgeGrant(ctx, tok); err != nil || res.Phase != board.Active {
		t.Fatalf("AcknowledgeGrant retry = (%+v, %v)", res, err)
	}
	phase.Store(6)
	if _, err := client.AcknowledgeGrant(ctx, tok); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("AcknowledgeGrant quarantined = %v, want errRecoveryRequired", err)
	}

	// ObserveAgentGeneration: conflict retry -> ok.
	phase.Store(2)
	if _, err := client.ObserveAgentGeneration(ctx, boardID, 7); err != nil {
		t.Fatalf("ObserveAgentGeneration retry = %v", err)
	}

	// WaitForGrant: YieldRequested -> ErrYieldRequested; Quarantined -> errRecoveryRequired.
	phase.Store(3)
	if _, err := client.WaitForGrant(ctx, ticket); !errors.Is(err, ErrYieldRequested) {
		t.Fatalf("WaitForGrant YieldRequested = %v, want ErrYieldRequested", err)
	}
	phase.Store(6)
	if _, err := client.WaitForGrant(ctx, ticket); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("WaitForGrant Quarantined = %v, want errRecoveryRequired", err)
	}

	// WaitForYieldRequest: invalid inputs, YieldRequested, Quarantined, GrantPending.
	if _, err := client.WaitForYieldRequest(ctx, LeaseToken{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("WaitForYieldRequest empty token = %v", err)
	}
	phase.Store(3)
	if snap, err := client.WaitForYieldRequest(ctx, tok); err != nil || snap.Phase != board.YieldRequested {
		t.Fatalf("WaitForYieldRequest YieldRequested = (%+v, %v)", snap, err)
	}
	phase.Store(6)
	if _, err := client.WaitForYieldRequest(ctx, tok); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("WaitForYieldRequest Quarantined = %v", err)
	}
	phase.Store(1)
	if _, err := client.WaitForYieldRequest(ctx, tok); !errors.Is(err, ErrStaleLease) {
		t.Fatalf("WaitForYieldRequest GrantPending = %v, want ErrStaleLease", err)
	}

	// Checkpoint: conflict retry -> Draining, idempotent when already Draining, error when Active.
	phase.Store(3)
	if snap, err := client.Checkpoint(ctx, tok); err != nil || snap.Phase != board.Draining {
		t.Fatalf("Checkpoint retry = (%+v, %v)", snap, err)
	}
	phase.Store(4)
	if snap, err := client.Checkpoint(ctx, tok); err != nil || snap.Phase != board.Draining {
		t.Fatalf("Checkpoint idempotent Draining = (%+v, %v)", snap, err)
	}
	phase.Store(2)
	if _, err := client.Checkpoint(ctx, tok); !errors.Is(err, errNoYieldRequest) {
		t.Fatalf("Checkpoint Active = %v, want errNoYieldRequest", err)
	}

	// FinishRecovery: conflict on challenge + conflict on complete -> Idle; bad/nil producer errors.
	phase.Store(5)
	if _, err := client.FinishRecovery(ctx, boardID, nil); !errors.Is(err, ErrNeutralUnavailable) {
		t.Fatalf("FinishRecovery nil producer = %v", err)
	}
	if _, err := client.FinishRecovery(ctx, boardID, stubNeutralProducer{receipt: nil}); !errors.Is(err, ErrInvalidNeutralProof) {
		t.Fatalf("FinishRecovery empty receipt = %v", err)
	}
	if snap, err := client.FinishRecovery(ctx, boardID, stubNeutralProducer{receipt: []byte("signed-proof")}); err != nil || snap.Phase != board.Ready {
		t.Fatalf("FinishRecovery retry = (%+v, %v)", snap, err)
	}
	phase.Store(2)
	if _, err := client.FinishRecovery(ctx, boardID, stubNeutralProducer{receipt: []byte("signed-proof")}); !errors.Is(err, ErrNoRecoveryPending) {
		t.Fatalf("FinishRecovery Active = %v, want ErrNoRecoveryPending", err)
	}

	// FetchPinnedArtifact error responses & invalid args.
	if _, err := client.FetchPinnedArtifact(ctx, boardID, attemptID, "../escape.elf"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("FetchPinnedArtifact traversal = %v", err)
	}
	if _, err := client.FetchPinnedArtifact(ctx, boardID, attemptID, "build/fw.elf"); err == nil {
		t.Fatal("FetchPinnedArtifact 404 must fail")
	}

	// waitConflict cancelled context returns ctx.Err().
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitConflict(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitConflict cancelled = %v", err)
	}
}

func FuzzBoardClientHILTimingAndSegmentW21(f *testing.F) {
	f.Add("observed", 6, 0, 30, 30, 120, 180, "hil.observe", "cid-ok")
	f.Add("default", 2, 1, 15, 30, 60, 180, "", "bad\ncid")
	f.Add("hil.conf", 5, 0, 10, 30, 50, 180, "flash.step", "cid_2")
	f.Add("manual", -1, -1, 0, 0, 9999, 0, "bad\tkey", "")

	task := w21ValidHILTask("ek-ra8d2-01")
	f.Fuzz(func(t *testing.T, src string, samples, rejected, valSec, flashSec, maxSec, deadlineSec int, segKey, cid string) {
		if len(src) > 32 || len(segKey) > 256 || len(cid) > 256 {
			return
		}
		ev := &store.HILTimingEvidence{
			Workload: hilspec.Workload{
				ManifestPath:    task.HIL.ManifestPath,
				BoardModel:      task.HIL.BoardModel,
				FixtureRevision: "rev-1",
				ProfileSHA256:   strings.Repeat("a", 64),
				ProgramFamily:   task.HIL.ProgramFamily,
				Mode:            hilspec.Mode(task.HIL.Mode),
			},
			Decision: hilspec.Decision{
				ValidityWindow:    time.Duration(valSec) * time.Second,
				FlashRestoreBound: time.Duration(flashSec) * time.Second,
				SafetyMaximum:     time.Duration(maxSec) * time.Second,
				Source:            src,
				Samples:           samples,
				RejectedRows:      rejected,
			},
		}
		_ = validHILTimingAssignment(ev, *task.HIL, deadlineSec)
		_ = usableSegmentKey(segKey)
		_, _ = withCorrelationID(context.Background(), cid)
	})
}
