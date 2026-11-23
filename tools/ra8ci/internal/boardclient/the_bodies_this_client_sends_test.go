// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/board"
	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/hilspec"
	"github.com/bsikar/ra8ci/internal/source"
	"github.com/bsikar/ra8ci/internal/store"
)

const (
	goldenFixedBoardID     = "ek-ra8d2"
	goldenFixedRequestID   = "01996f90-3415-7cfe-8ff1-600058131afd"
	goldenFixedLeaseID     = "01996f90-3415-7cfe-8ff1-600058131afe"
	goldenFixedAttemptID   = "01996f90-3415-7cfe-8ff1-600058131aff"
	goldenFixedSegmentID   = "01996f90-3415-7cfe-8ff1-600058131b00"
	goldenFixedPlanID      = "01996f90-3415-7cfe-8ff1-600058131b01"
	goldenFixedChallengeID = "01996f90-3415-7cfe-8ff1-600058131b02"
	goldenFixedTaskID      = "01996f90-3415-7cfe-8ff1-600058131b03"
	goldenFixedRunID       = "01996f90-3415-7cfe-8ff1-600058131b04"
	normalizedReqID        = "01928000-0000-7000-8000-000000000001"
	normalizedLeaseID      = "01928000-0000-7000-8000-000000000002"
)

var goldenFixedTime = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func newGoldenTestClient(t *testing.T, handler http.HandlerFunc) (*Client, func()) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	base, err := url.Parse(server.URL)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	return &Client{base: base, http: server.Client(), poll: time.Millisecond}, server.Close
}

func checkGolden(t *testing.T, name, method, path string, body []byte) {
	t.Helper()
	goldenPath := filepath.Join("testdata", "bodies", name+".golden")
	got := method + " " + path + "\n" + string(body)
	if os.Getenv("RA8CI_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("missing golden file %s: %v", goldenPath, err)
	}
	if string(wantBytes) != got {
		t.Fatalf("wire bytes mismatch for %s:\n got:\n%s\nwant:\n%s", name, got, string(wantBytes))
	}
}

func goldenActiveBoard(t *testing.T) board.Snapshot {
	t.Helper()
	state, err := board.New(goldenFixedBoardID)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = board.Apply(state, board.Enqueue{
		Actor: "human", Waiter: board.Waiter{
			ID: goldenFixedRequestID, LeaseID: goldenFixedLeaseID, Holder: "human",
			Class: board.ClassHuman, Reason: "test", Duration: time.Hour,
		},
	}, goldenFixedTime)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = board.Apply(state, board.AcknowledgeGrant{
		Actor: "agent", LeaseID: goldenFixedLeaseID,
		Generation: state.Generation, InstalledGeneration: state.Generation,
	}, goldenFixedTime)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func goldenHILTask() catalog.Task {
	return catalog.Task{
		Name:            "hil-demo",
		Version:         1,
		Tier:            "required",
		Scope:           "hil",
		OS:              []string{"linux"},
		DeadlineSeconds: 60,
		BoardPolicy:     "exclusive",
		Steps:           []catalog.Step{{Name: "observe", Program: "echo"}},
		Retry:           catalog.RetryPolicy{MaxAttempts: 1},
		HIL: &catalog.HILTask{
			BoardID:             goldenFixedBoardID,
			BoardModel:          "EK-RA8D2",
			ManifestPath:        "examples/ek_ra8d2/hw_validated/hil/uart_hello/hil.conf",
			ProgramFamily:       "uart-hello",
			Mode:                "uart_scrape",
			ObservationStep:     "observe",
			FlashRestoreSeconds: 10,
		},
	}
}

func goldenHILAssignment() store.BoardHILAssignment {
	task := goldenHILTask()
	return store.BoardHILAssignment{
		Attempt: store.Attempt{
			ID:        goldenFixedAttemptID,
			TaskID:    goldenFixedTaskID,
			AttemptNo: 1,
			State:     "running",
		},
		Task:            task,
		RunID:           goldenFixedRunID,
		Repository:      "fixture-owner/ra8-firmware",
		Branch:          "test",
		CommitSHA:       strings.Repeat("a", 40),
		SnapshotSHA256:  strings.Repeat("b", 64),
		SourceAlgorithm: source.Algorithm,
		CatalogSHA256:   strings.Repeat("c", 64),
		HILTiming: &store.HILTimingEvidence{
			Workload: hilspec.Workload{
				ManifestPath:    task.HIL.ManifestPath,
				BoardModel:      task.HIL.BoardModel,
				FixtureRevision: "fixture-v2",
				ProfileSHA256:   strings.Repeat("d", 64),
				ProgramFamily:   task.HIL.ProgramFamily,
				Mode:            hilspec.Mode(task.HIL.Mode),
			},
			Decision: hilspec.Decision{
				ValidityWindow:    30 * time.Second,
				FlashRestoreBound: 10 * time.Second,
				SafetyMaximum:     time.Hour,
				Source:            "default",
			},
		},
	}
}

func TestTheBodiesThisClientSends(t *testing.T) {
	t.Run("RequestTake", testBodyRequestTake)
	t.Run("Cancel", testBodyCancel)
	t.Run("AcknowledgeGrant", testBodyAcknowledgeGrant)
	t.Run("ObserveAgentGeneration", testBodyObserveAgentGeneration)
	t.Run("ClaimNextHILAttempt", testBodyClaimNextHILAttempt)
	t.Run("CompleteHILAttempt", testBodyCompleteHILAttempt)
	t.Run("BeginSegment", testBodyBeginSegment)
	t.Run("FinishSegment", testBodyFinishSegment)
	t.Run("Checkpoint", testBodyCheckpoint)
	t.Run("Heartbeat", testBodyHeartbeat)
	t.Run("StartRecovery", testBodyStartRecovery)
	t.Run("Extend", testBodyExtend)
	t.Run("Free", testBodyFree)
	t.Run("FinishRecovery", testBodyFinishRecovery)
	t.Run("HILObservations", testBodyHILObservations)
}

func testBodyRequestTake(t *testing.T) {
	var capturedBody []byte
	state, _ := board.New(goldenFixedBoardID)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var parsed struct {
			RequestID       string `json:"request_id"`
			LeaseID         string `json:"lease_id"`
			Why             string `json:"why"`
			DurationSeconds int64  `json:"duration_seconds"`
		}
		_ = json.Unmarshal(raw, &parsed)
		normalized := strings.Replace(string(raw), parsed.RequestID, normalizedReqID, 1)
		normalized = strings.Replace(normalized, parsed.LeaseID, normalizedLeaseID, 1)
		capturedBody = []byte(normalized)
		enqueued, _, _ := board.Apply(state, board.Enqueue{Actor: "agent", Waiter: board.Waiter{
			ID: parsed.RequestID, LeaseID: parsed.LeaseID, Holder: "agent",
			Class: board.ClassHuman, Reason: parsed.Why, Duration: time.Duration(parsed.DurationSeconds) * time.Second,
		}}, goldenFixedTime)
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: enqueued})
	})
	defer closeServer()

	ticket, err := client.RequestTake(context.Background(), goldenFixedBoardID, board.ClassHuman, "testing take", 60*time.Second)
	if err != nil {
		t.Fatalf("RequestTake failed: %v", err)
	}
	if ticket.BoardID != goldenFixedBoardID {
		t.Fatalf("unexpected ticket: %+v", ticket)
	}
	checkGolden(t, "RequestTake", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/take", capturedBody)
}

func testBodyCancel(t *testing.T) {
	var capturedBody []byte
	state, _ := board.New(goldenFixedBoardID)
	state, _, _ = board.Apply(state, board.Enqueue{Actor: "human", Waiter: board.Waiter{
		ID: "01996f90-3415-7cfe-8ff1-600058131b08", LeaseID: "01996f90-3415-7cfe-8ff1-600058131b09",
		Holder: "human", Class: board.ClassHuman, Reason: "first", Duration: time.Hour,
	}}, goldenFixedTime)
	state, _, _ = board.Apply(state, board.Enqueue{Actor: "human", Waiter: board.Waiter{
		ID: goldenFixedRequestID, LeaseID: goldenFixedLeaseID, Holder: "human",
		Class: board.ClassHuman, Reason: "second", Duration: time.Hour,
	}}, goldenFixedTime.Add(time.Second))

	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after, _, _ := board.Apply(state, board.CancelWaiter{WaiterID: goldenFixedRequestID}, goldenFixedTime.Add(2*time.Second))
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: after})
	})
	defer closeServer()

	ticket := Ticket{BoardID: goldenFixedBoardID, RequestID: goldenFixedRequestID, LeaseID: goldenFixedLeaseID}
	if err := client.Cancel(context.Background(), ticket); err != nil {
		t.Fatalf("Cancel failed: %v", err)
	}
	checkGolden(t, "Cancel", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/waiters/"+goldenFixedRequestID+"/cancel", capturedBody)
}

func testBodyAcknowledgeGrant(t *testing.T) {
	var capturedBody []byte
	state, _ := board.New(goldenFixedBoardID)
	state, _, _ = board.Apply(state, board.Enqueue{Actor: "human", Waiter: board.Waiter{
		ID: goldenFixedRequestID, LeaseID: goldenFixedLeaseID, Holder: "human",
		Class: board.ClassHuman, Reason: "test", Duration: time.Minute,
	}}, goldenFixedTime)
	token := testToken(state)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after, _, _ := board.Apply(state, board.AcknowledgeGrant{
			Actor: "agent", LeaseID: goldenFixedLeaseID,
			Generation: state.Generation, InstalledGeneration: state.Generation,
		}, goldenFixedTime)
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: after})
	})
	defer closeServer()

	if _, err := client.AcknowledgeGrant(context.Background(), token); err != nil {
		t.Fatalf("AcknowledgeGrant failed: %v", err)
	}
	checkGolden(t, "AcknowledgeGrant", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/agent/ack", capturedBody)
}

func testBodyObserveAgentGeneration(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after, _, _ := board.Apply(state, board.ObserveAgentGeneration{HighWater: state.Generation}, goldenFixedTime)
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: after})
	})
	defer closeServer()

	if _, err := client.ObserveAgentGeneration(context.Background(), goldenFixedBoardID, state.Generation); err != nil {
		t.Fatalf("ObserveAgentGeneration failed: %v", err)
	}
	checkGolden(t, "ObserveAgentGeneration", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/agent/observe", capturedBody)
}

func testBodyClaimNextHILAttempt(t *testing.T) {
	var capturedBody []byte
	assignment := goldenHILAssignment()
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		jsonResponse(w, http.StatusOK, map[string]any{"assignment": assignment})
	})
	defer closeServer()

	got, err := client.ClaimNextHILAttempt(context.Background(), goldenFixedBoardID, goldenFixedLeaseID, "runner-1", 4, 8589934592, 0.5, json.RawMessage(`{"os":"linux"}`))
	if err != nil || got == nil {
		t.Fatalf("ClaimNextHILAttempt failed: %v", err)
	}
	checkGolden(t, "ClaimNextHILAttempt", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/hil-attempts/claim", capturedBody)
}

func testBodyCompleteHILAttempt(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	token := testToken(state)
	assignment := goldenHILAssignment()
	completion := store.BoardHILCompletion{
		AttemptID:        goldenFixedAttemptID,
		LeaseID:          token.LeaseID,
		Generation:       token.Generation,
		Result:           "failed",
		EvidenceComplete: true,
		Reason:           "hardware timeout",
		Steps:            []store.HILStep{{Key: "observe", State: "failed"}},
	}
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		jsonResponse(w, http.StatusOK, map[string]string{"attempt_id": goldenFixedAttemptID, "result": "failed"})
	})
	defer closeServer()

	if err := client.CompleteHILAttempt(context.Background(), token, assignment, completion); err != nil {
		t.Fatalf("CompleteHILAttempt failed: %v", err)
	}
	checkGolden(t, "CompleteHILAttempt", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/hil-attempts/"+goldenFixedAttemptID+"/complete", capturedBody)
}

func testBodyBeginSegment(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	token := testToken(state)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		jsonResponse(w, http.StatusCreated, store.BoardSegment{
			ID:         goldenFixedSegmentID,
			BoardID:    token.BoardID,
			LeaseID:    token.LeaseID,
			Generation: token.Generation,
			AttemptID:  goldenFixedAttemptID,
			Key:        "flash",
			StartedAt:  goldenFixedTime,
			DeadlineAt: goldenFixedTime.Add(time.Minute),
		})
	})
	defer closeServer()

	_, err := client.BeginSegment(context.Background(), token, goldenFixedAttemptID, "flash", 5*time.Second, 2*time.Second)
	if err != nil {
		t.Fatalf("BeginSegment failed: %v", err)
	}
	checkGolden(t, "BeginSegment", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/segments/begin", capturedBody)
}

func testBodyFinishSegment(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	token := testToken(state)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})
	defer closeServer()

	if err := client.FinishSegment(context.Background(), token, goldenFixedAttemptID, goldenFixedSegmentID, "completed"); err != nil {
		t.Fatalf("FinishSegment failed: %v", err)
	}
	checkGolden(t, "FinishSegment", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/segments/"+goldenFixedSegmentID+"/finish", capturedBody)
}

func testBodyCheckpoint(t *testing.T) {
	var capturedBody []byte
	state, _ := board.New(goldenFixedBoardID)
	state, _, _ = board.Apply(state, board.Enqueue{Actor: "ci-one", Waiter: board.Waiter{
		ID: goldenFixedRequestID, LeaseID: goldenFixedLeaseID, Holder: "ci-one", Class: board.ClassCI,
		Duration: time.Hour, Reason: "ci",
	}}, goldenFixedTime)
	state, _, _ = board.Apply(state, board.AcknowledgeGrant{
		Actor: "agent", LeaseID: goldenFixedLeaseID, Generation: state.Generation, InstalledGeneration: state.Generation,
	}, goldenFixedTime.Add(time.Second))
	state, _, _ = board.Apply(state, board.Enqueue{Actor: "human-one", Waiter: board.Waiter{
		ID: "01996f90-3415-7cfe-8ff1-600058131b08", LeaseID: "01996f90-3415-7cfe-8ff1-600058131b09",
		Holder: "human-one", Class: board.ClassHuman, Duration: time.Hour, Reason: "human",
	}}, goldenFixedTime.Add(2*time.Second))
	token := testToken(state)

	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after, _, _ := board.Apply(state, board.BeginDrain{
			Actor: "agent", LeaseID: goldenFixedLeaseID, Generation: state.Generation,
		}, goldenFixedTime.Add(3*time.Second))
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: after})
	})
	defer closeServer()

	if _, err := client.Checkpoint(context.Background(), token); err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}
	checkGolden(t, "Checkpoint", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/checkpoint", capturedBody)
}

func testBodyHeartbeat(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	token := testToken(state)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after, _, _ := board.Apply(state, board.HolderHeartbeat{
			LeaseID: token.LeaseID, Generation: token.Generation,
		}, goldenFixedTime.Add(time.Minute))
		jsonResponse(w, http.StatusOK, heartbeatResponse{
			Snapshot: after,
			Liveness: livenessResponse{
				Held:      true,
				LeaseID:   token.LeaseID,
				ExpiresAt: &after.Lease.ExpiresAt,
			},
		})
	})
	defer closeServer()

	if _, _, err := client.Heartbeat(context.Background(), token); err != nil {
		t.Fatalf("Heartbeat failed: %v", err)
	}
	checkGolden(t, "Heartbeat", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/leases/"+token.LeaseID+"/heartbeat", capturedBody)
}

func testBodyStartRecovery(t *testing.T) {
	var capturedBody []byte
	state, _ := board.New(goldenFixedBoardID)
	state.Phase = board.RecoveryRequired
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after := state
		after.Phase = board.Recovering
		after.Version++
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: after})
	})
	defer closeServer()

	if _, err := client.StartRecovery(context.Background(), goldenFixedBoardID, goldenFixedPlanID, "operator hardware recovery"); err != nil {
		t.Fatalf("StartRecovery failed: %v", err)
	}
	checkGolden(t, "StartRecovery", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/recovery/start", capturedBody)
}

func testBodyExtend(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	token := testToken(state)
	newExpiry := token.ExpiresAt.Add(time.Hour)
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		after, _, _ := board.Apply(state, board.Extend{
			Actor: "agent", LeaseID: token.LeaseID, Generation: token.Generation,
			NewExpiry: newExpiry, Reason: "need more time",
		}, goldenFixedTime.Add(time.Minute))
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: after})
	})
	defer closeServer()

	if _, err := client.Extend(context.Background(), token, newExpiry, "need more time"); err != nil {
		t.Fatalf("Extend failed: %v", err)
	}
	checkGolden(t, "Extend", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/leases/"+token.LeaseID+"/extend", capturedBody)
}

func testBodyFree(t *testing.T) {
	var capturedBody []byte
	state := goldenActiveBoard(t)
	token := testToken(state)
	producer := &receiptProducer{receipt: []byte{1, 2, 3, 4}}
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		if r.URL.Path == "/v1/boards/"+goldenFixedBoardID+"/neutral-challenge" {
			jsonResponse(w, http.StatusCreated, store.NeutralChallenge{
				ID:              goldenFixedChallengeID,
				BoardID:         goldenFixedBoardID,
				LeaseID:         token.LeaseID,
				Generation:      token.Generation,
				SnapshotVersion: state.Version,
				Purpose:         "release",
				Nonce:           "valid-nonce",
				ProfileSHA256:   strings.Repeat("d", 64),
				FixtureRevision: "fixture-v2",
				ExpiresAt:       time.Now().Add(time.Hour),
			})
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		ready, _ := board.New(goldenFixedBoardID)
		ready.Version = state.Version + 1
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: ready})
	})
	defer closeServer()

	if _, err := client.Free(context.Background(), token, producer); err != nil {
		t.Fatalf("Free failed: %v", err)
	}
	checkGolden(t, "Free", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/leases/"+token.LeaseID+"/free", capturedBody)
}

func testBodyFinishRecovery(t *testing.T) {
	var capturedBody []byte
	producer := &receiptProducer{receipt: []byte{1, 2, 3, 4}}
	state, _ := board.New(goldenFixedBoardID)
	state.Phase = board.Recovering
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			jsonResponse(w, http.StatusOK, state)
			return
		}
		if r.URL.Path == "/v1/boards/"+goldenFixedBoardID+"/neutral-challenge" {
			jsonResponse(w, http.StatusCreated, store.NeutralChallenge{
				ID:              goldenFixedChallengeID,
				BoardID:         goldenFixedBoardID,
				SnapshotVersion: state.Version,
				Purpose:         "recovery",
				RecoveryPlanID:  goldenFixedPlanID,
				Nonce:           "valid-nonce",
				ProfileSHA256:   strings.Repeat("d", 64),
				FixtureRevision: "fixture-v2",
				ExpiresAt:       time.Now().Add(time.Hour),
			})
			return
		}
		capturedBody, _ = io.ReadAll(r.Body)
		ready, _ := board.New(goldenFixedBoardID)
		ready.Version = state.Version + 1
		jsonResponse(w, http.StatusOK, commandResponse{Snapshot: ready})
	})
	defer closeServer()

	if _, err := client.FinishRecovery(context.Background(), goldenFixedBoardID, producer); err != nil {
		t.Fatalf("FinishRecovery failed: %v", err)
	}
	checkGolden(t, "FinishRecovery", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/recovery/complete", capturedBody)
}

func testBodyHILObservations(t *testing.T) {
	var capturedBody []byte
	task := goldenHILTask()
	workload := hilspec.Workload{
		ManifestPath:    task.HIL.ManifestPath,
		BoardModel:      task.HIL.BoardModel,
		ProgramFamily:   task.HIL.ProgramFamily,
		Mode:            hilspec.Mode(task.HIL.Mode),
		FixtureRevision: "fixture-v2",
		ProfileSHA256:   strings.Repeat("a", 64),
	}
	client, closeServer := newGoldenTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		jsonResponse(w, http.StatusOK, map[string]any{
			"task_name":    task.Name,
			"workload":     workload,
			"observations": []hilspec.HistoricalObservation{{Workload: workload, Duration: time.Minute}},
		})
	})
	defer closeServer()

	if _, _, err := client.HILObservations(context.Background(), goldenFixedBoardID, task); err != nil {
		t.Fatalf("HILObservations failed: %v", err)
	}
	checkGolden(t, "HILObservations", http.MethodPost, "/v1/boards/"+goldenFixedBoardID+"/hil-observations", capturedBody)
}
